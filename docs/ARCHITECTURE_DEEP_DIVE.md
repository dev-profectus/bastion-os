# BastionOS `v1.16.0`: a arquitetura por dentro

Para quem escreveu o projeto o saber explicar sem abrir o código. Cada secção diz o problema, a decisão, onde está no código e o que ela custa. Os limites estão aqui tal como são: numa entrevista, saber onde o desenho acaba vale mais do que dizer que é seguro.

O registo completo das revisões de segurança (B1 a B62) está no [`SECURITY_AUDIT.md`](../SECURITY_AUDIT.md).

**Índice:** [1. Em dois minutos](#1-em-dois-minutos) · [2. O que se defende](#2-o-que-se-defende-e-de-quem) · [3. Core e agente](#3-core-e-agente-separados-sem-dockersock) · [4. TLS](#4-tls-13-preso-a-uma-chave-ed25519) · [5. Emparelhar](#5-emparelhar-sem-enviar-o-código) · [6. Aprovar](#6-aprovação-wysiwys) · [7. Fila](#7-a-fila-com-hmac) · [8. Vários PCs](#8-até-cinco-computadores-e-revogação) · [9. Registo](#9-registo-de-auditoria-encadeado) · [10. Cópias](#10-cópias-com-restic-e-backuppolicy) · [11. Listas fechadas](#11-métricas-alertas-e-diagnóstico-em-lista-fechada) · [12. Assistente](#12-o-assistente-só-propõe) · [13. Estado antigo](#13-dados-de-versões-anteriores) · [14. Testes e CI](#14-testes-e-ci) · [15. Mapa de ficheiros](#15-mapa-de-ficheiros) · [16. Trade-offs](#16-trade-offs-numa-tabela) · [17. Perguntas](#17-perguntas-prováveis-e-respostas-curtas)

---

## 1. Em dois minutos

O BastionOS transforma um mini-PC numa cloud pessoal que se gere por uma app de secretária, sem terminal nem browser. São três programas:

| Programa | Tecnologia | Corre como | Pode | Não pode |
| :-- | :-- | :-- | :-- | :-- |
| **Bastion** (app) | Tauri v2, Rust, React 19 | o utilizador, no PC | mostrar, propor e **assinar** | falar com uma caixa que não provou a sua chave |
| **bastion-core** | FastAPI, SQLite | utilizador `bastion`, sem privilégios | verificar assinaturas, pôr trabalhos na fila | tocar no Docker, na shell ou no disco fora de `/var/lib/bastion` |
| **bastion-agent** | Python, systemd | `root` | executar 17 ações de uma lista fechada | escutar na rede ou aceitar texto livre |

```mermaid
flowchart LR
    APP["App (Tauri)<br/>chave Ed25519 do PC"] <-->|"TLS 1.3, chave da caixa fixada<br/>respostas assinadas"| CORE["bastion-core<br/>sem privilégios"]
    CORE -->|"linha aprovada + HMAC"| DB[("SQLite WAL")]
    DB -->|"só linhas com HMAC válido"| AGENT["bastion-agent<br/>root, sem rede"]
    AGENT --> APPS["Docker, restic, AdGuard"]
    AGENT -->|"snapshot.json"| CORE
```

**O caminho de um clique.** Reiniciar uma aplicação passa por seis passos:

1. A app pede `app.restart`. O core valida, guarda a proposta como `pending` e devolve um cartão.
2. A app mostra o título que **ela própria** calculou e os parâmetros exatos.
3. O dono aprova. O lado nativo assina `approve:{caixa}:{id}:{ação}:{sha256(parâmetros)}`.
4. O core relê a linha, confirma o HMAC, o nível e a assinatura de um computador emparelhado. Só então a marca `approved`, com um HMAC novo, na mesma transação que a entrada do registo.
5. O agente, que lê a fila de 2 em 2 segundos, verifica o HMAC, reclama o trabalho e executa-o.
6. O agente assina o resultado. O core só o audita se essa assinatura for válida.

A ideia que liga tudo: **quem está exposto à rede não tem poder, e quem tem poder não está exposto à rede.**

---

## 2. O que se defende, e de quem

| Atacante | O que consegue | O que o trava |
| :-- | :-- | :-- |
| Alguém na rede de casa | ler o estado e os alertas, propor ações, gastar limites por minuto | não assina, logo não aprova; TLS com chave fixada; limites por endereço |
| Uma caixa falsa (mDNS, ARP) | anunciar-se na rede | não tem a chave privada, e a app não lhe envia nada |
| Uma página web aberta no PC | tentar DNS rebinding | `HostFilter` só responde a IP, nomes sem ponto e `.local`; CORS fechado |
| Quem escreve na base de dados sem o segredo | alterar linhas da fila | HMAC inválido: bloqueado e registado |
| O core comprometido | pedir qualquer ação **do catálogo** e mentir à app | sem shell nem Docker; a app não acredita em títulos; 14 dias de cópias ficam sempre |
| Uma aplicação comprometida | o seu próprio contentor | `cap_drop: ALL`, `no-new-privileges`, limites; o agente não segue links deixados por ela |
| O assistente de IA enganado | propor uma ação do catálogo | o dono vê o cartão e decide |

**Fora do alcance**, e convém dizê-lo primeiro: quem já tem `root` na caixa, quem a leva com o disco ligado e quem controla um computador emparelhado. Este último pode tudo o que o dono pode, até ser revogado.

---

## 3. Core e agente separados, sem `docker.sock`

**Problema.** Os painéis de self-hosting costumam montar o `docker.sock` no servidor web. Quem fala com esse socket arranca um contentor com `/` montado, por isso **acesso ao socket é root**. Uma falha no servidor web passa a ser uma falha de root.

**Decisão.** Dois processos, com uma base de dados pelo meio:

- O **core** ([`bastion-core.service`](../deploy/systemd/bastion-core.service)) corre com `User=bastion`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome` e `PrivateTmp`. Só escreve em `/var/lib/bastion` e não está no grupo `docker`.
- O **agente** ([`daemon.py`](../services/agent/src/bastion_agent/daemon.py)) é `root`, mas não abre nenhuma porta. A entrada dele é a tabela `action_queue`, e a saída são o resultado assinado, o `snapshot.json` e as linhas das apps.

**Como o agente limita o que faz** ([`executor.py`](../services/agent/src/bastion_agent/executor.py)):

- `ALLOWED_ACTIONS` é uma lista fechada, com ramos `if action == …`. Não há uma ação do género «corre isto».
- Os `docker-compose.yml` são gerados por [`templates.py`](../services/agent/src/bastion_agent/templates.py). Nenhum texto que chega da rede entra neles.
- Antes de arrancar, `compose-guard --min-score 80` avalia a stack. Se o arranque ou o healthcheck falharem, volta o ficheiro `.prev`.
- Um trabalho interrompido por um reinício fica `failed` e **nunca** é repetido: repetir um restauro às cegas é pior do que falhar.

**O que custa:**

- **Latência:** até 2 s entre aprovar e começar. Um socket seria imediato, mas era mais uma superfície aberta entre os dois.
- **Um trabalho de cada vez:** uma cópia que demore 6 h segura os outros. Em troca, não há corridas entre, por exemplo, uma cópia e um restauro.
- **O agente não está confinado pelo systemd** além de `PrivateTmp`. Gere Docker, discos e unidades, e confiná-lo a sério pedia dividi-lo. É a melhoria de isolamento que eu faria a seguir.
- **O `compose-guard` é dispensado se o binário faltar:** o agente avisa no log e na telemetria, mas arranca. Como as stacks são fixas e pontuadas no CI, é uma segunda barreira e não a única.

---

## 4. TLS 1.3 preso a uma chave Ed25519

**Problema.** Uma caixa em casa não tem domínio público, logo não tem certificado de uma autoridade. As saídas habituais são más: HTTP simples, avisos do browser que se aprendem a ignorar, ou uma CA própria para instalar em cada PC.

**Decisão.** Não perguntar «quem garante este nome?», mas sim «é a mesma chave com que emparelhei?». É o modelo do SSH, sem o «confias nesta impressão digital?» que toda a gente aceita: a primeira ligação é provada com o código de fábrica (secção 5).

**Do lado da caixa** ([`tls.py`](../services/core/src/bastion_core/tls.py), [`identity.py`](../services/core/src/bastion_core/identity.py)):

- A chave `box_ed25519.key` nasce no primeiro arranque, com permissões `0600`. Se ficar danificada, **não é gerada outra**: isso seria igual a um ataque, aos olhos da app.
- `server_context()` só aceita TLS 1.3 e usa `num_tickets = 0`. Sem retoma de sessão, cada ligação volta a provar a chave.
- O certificado é autoassinado e vale até 9999. As datas não contam, porque ninguém as verifica.

**Do lado do PC** ([`tls.rs`](../apps/desktop/src-tauri/src/tls.rs)):

- O verificador `OnlyKey` compara os 32 bytes da chave pública do certificado e ignora nome, datas e emissor. O TLS 1.3 obriga quem responde a assinar o handshake, por isso copiar o certificado não serve de nada.
- Não há proxy, redirecionamentos nem SNI. Cada resposta tem um tamanho máximo e um prazo.
- A janela React **não chega à rede**: a CSP só a deixa falar com o próprio PC. Os pedidos à caixa passam por um comando nativo.

**Uma segunda camada.** Cada resposta leva também a assinatura da caixa sobre método, caminho, nonce, hash do pedido, estado e hash do corpo (`SignedResponses`). É anterior ao TLS e ficou: liga a resposta **a este pedido**, e é verificada noutro código e noutra linguagem.

**O que custa:**

- Um cliente genérico (curl, Prometheus) precisa do certificado publicado em `/var/lib/bastion/box_tls.crt`.
- Perder a chave da caixa obriga a emparelhar tudo de novo. Não há rotação.
- O Python só carrega a chave TLS a partir de um ficheiro. A unidade aponta `TMPDIR` para `/run`, que está em memória, e por isso a cópia não chega ao disco.

---

## 5. Emparelhar sem enviar o código

**Problema.** O código de fábrica é curto (40 bits) para se poder escrever à mão. Se a app o enviasse, uma caixa falsa ficava com ele e usava-o na verdadeira.

**Decisão** ([`crypto.py`](../services/core/src/bastion_core/crypto.py), `pairing_key` e `pairing_proof`): os dois lados provam que o sabem e ninguém o diz.

```mermaid
sequenceDiagram
    participant A as App
    participant C as Caixa
    A->>C: ligação TLS, lê a chave pública da caixa
    Note over A,C: K = scrypt(código, sal = chave da caixa)
    A->>C: a minha chave, nonce, HMAC(K, "client" + tudo isto)
    C->>C: confere e guarda a chave do PC
    C->>A: HMAC(K, "box" + o mesmo)
    A->>A: confere e só agora guarda a chave da caixa
```

- **O sal é a chave da caixa.** Uma prova feita para uma caixa falsa não serve na verdadeira.
- **`client` e `box` entram na mensagem**, para ninguém devolver a prova que recebeu.
- **O scrypt** (32 MiB, cerca de 0,1 s) encarece tentar os 2⁴⁰ códigos contra uma gravação. Ao vivo há um limite de 5 falhas em 5 minutos.

**O que custa.** Um PAKE (SPAKE2, OPAQUE) não deixaria nada para testar fora de linha. Escolhi scrypt e HMAC porque existem em bibliotecas auditadas nos dois lados e o código deixa de admitir computadores novos depois do primeiro emparelhamento. Se os códigos fossem mais curtos, a escolha certa era o PAKE.

**Kit de Emergência** ([`recovery.py`](../services/core/src/bastion_core/recovery.py)). Em papel está uma chave de 100 bits aleatórios. Dela saem uma semente Ed25519, com que o novo PC assina o pedido, e uma chave com que a caixa prova que conhece o Kit. A caixa só guarda a metade pública e a chave de prova. Usar o Kit retira o acesso a todos os computadores anteriores. Sem scrypt, porque 100 bits aleatórios não se adivinham.

---

## 6. Aprovação WYSIWYS

*What You See Is What You Sign*: o que se assina é exatamente o que se viu.

**Problema.** Uma assinatura perfeita não serve de nada se a caixa puder mostrar «Reiniciar aplicação» e pedir a assinatura de «Repor de fábrica».

**Decisão:**

1. **A app não confia nos textos da caixa.** [`actions.ts`](../apps/desktop/src/actions.ts) tem o seu próprio catálogo de títulos e níveis, e um teste do core garante que é igual ao do [`simulator.py`](../services/core/src/bastion_core/simulator.py). Uma ação desconhecida não se consegue assinar.
2. **Os parâmetros aparecem tal como serão assinados**, e a assinatura cobre o SHA-256 do seu JSON canónico.
3. **A mensagem diz tudo o que importa:** `approve:{chave da caixa}:{id}:{ação}:{sha256(parâmetros)}`. Não serve noutra caixa, noutra proposta nem com outros números.
4. **Cada finalidade tem o seu prefixo e o seu comando nativo** (`approve`, `reject`, `wizard.complete`, `logs.read`, `devices.invite`, `audit.export`…). A janela nunca pede «assina este texto», por isso não há assinatura de uma finalidade que sirva noutra.
5. Python, TypeScript e Rust têm de produzir os mesmos bytes. O [`protocol-vectors.json`](../apps/desktop/src/protocol-vectors.json) é lido pelos testes dos três.

**Do lado do core**, `approve_action` segue uma ordem com razão de ser:

| Passo | Porquê nesta ordem |
| :-- | :-- |
| Reler a linha da base de dados | o que está em memória pode já não ser a verdade |
| Estado `pending` | uma aprovação só vale uma vez |
| `_require_intact` (HMAC e nível do catálogo) | assinar uma linha adulterada seria legitimá-la |
| Assinatura de um computador emparelhado | é aqui que se decide quem manda |
| Confirmações do nível vermelho | só interessam depois de se saber quem pede |
| Regras de `device.add` e `device.revoke`, outra vez | podem ter mudado desde a proposta |
| Mudar o estado, a fila e o registo numa transação | ou ficam os três, ou nenhum |

**Os três níveis:** verde (diagnóstico e recuperação automática, no máximo 3 em 15 min), amarelo (um clique assinado) e vermelho (destrutivo ou difícil de desfazer, com dupla confirmação).

**O que custa, e a pergunta difícil:**

- **A dupla confirmação do nível vermelho é pedida pela app e não é provada à caixa.** São dois campos no pedido, fora da assinatura. Protege de um clique distraído, não de um PC comprometido. A solução é uma chave no TPM que só assine depois do Windows Hello, e está planeada.
- **A chave do PC está num ficheiro do perfil do utilizador**, sem o cofre do sistema. Um programa malicioso nessa conta consegue lê-la. A mesma mudança resolve as duas coisas.
- O core ainda aceita a mensagem sem a chave da caixa, que as apps até à `v1.10.0` assinam.

---

## 7. A fila com HMAC

**Problema.** O core e o agente partilham um ficheiro SQLite em que o core escreve. Como é que um processo `root` sabe que uma linha «aprovada» o foi mesmo?

**Decisão** ([`store.py`](../services/core/src/bastion_core/store.py) e [`executor.py`](../services/agent/src/bastion_agent/executor.py)). Cada linha leva um HMAC-SHA256 sobre o JSON canónico de `{id, action, tier, params, status}`.

- **O estado entra na assinatura.** Sem ele, bastava um `UPDATE … SET status='approved'` para saltar a aprovação.
- **Reclamar é atómico:** `UPDATE … SET status='running' WHERE id=? AND status='approved'`. Se não mudou uma linha, outro já a tinha.
- **O agente assina também o resultado,** e o core só audita resultados com HMAC válido.
- A comparação é feita com `compare_digest`, em tempo constante.

**Porquê SQLite e não Redis, RabbitMQ ou um socket?** A caixa tem um produtor, um consumidor e poucos trabalhos por dia. O SQLite já lá estava, dá transações que juntam fila, estado e registo, e sobrevive a um corte de luz (WAL com `synchronous=FULL`). Um broker era mais um serviço para proteger e uma segunda fonte de verdade.

**O que custa. Esta é a limitação mais importante do desenho.** O HMAC é simétrico: o core **tem** o segredo. Protege de quem mexe na base de dados, não de um core comprometido, que pode assinar qualquer ação do catálogo.

**Como se resolvia:** o agente verificar ele próprio a assinatura Ed25519 do dono, que o core só transportaria. Falta isso porque o agente teria de saber, sem perguntar ao core, que computadores estão emparelhados, e porque os trabalhos dos timers não têm dono presente para assinar. Até lá, o dano é limitado de outra forma: o catálogo é fechado, e nem um trabalho bem assinado deixa menos de 14 dias de cópias.

---

## 8. Até cinco computadores, e revogação

**Problema.** Dar acesso a um segundo PC sem criar uma porta que alguém na rede possa usar.

**Decisão** ([`invitation.py`](../services/core/src/bastion_core/invitation.py)). São precisas **duas coisas independentes**: um código e uma aprovação assinada.

```mermaid
sequenceDiagram
    participant P as PC emparelhado
    participant C as Caixa
    participant N as PC novo
    P->>C: convite, assinado
    C->>P: ADD-XXXX-XXXX (10 min, uma utilização)
    N->>C: a minha chave + prova de que sei o código
    C->>C: cria a proposta vermelha device.add
    Note over P,N: o dono compara a impressão digital nos dois ecrãs
    P->>C: aprovação assinada (nome, impressão digital, chave inteira)
    C->>N: já pode assinar
```

- **O código não dá acesso a nada**, só permite pedir. Está em memória, dura 10 minutos, gasta-se no primeiro pedido e aguenta 1000 erros ao todo.
- **A impressão digital é calculada em cada PC** a partir da chave. A app não mostra a que a caixa disser.
- **`device.add` não se pode propor pela rede**, nem pelo assistente (`RESERVED_ACTIONS`). Só nasce de um convite gasto.
- **Cada entrada do registo diz quem assinou** (`signed_by`), e cada computador diz quem o deixou entrar (`added_by`).

**Revogar** é uma ação vermelha que assina o identificador **e** a impressão digital. Não se pode revogar o único computador nem o próprio. Com ele vão os convites que fez e os Kits que criou; de outra forma, quem perdeu o acesso voltava com um papel.

**O que custa:**

- **Todos têm o mesmo poder.** Um PC roubado pode revogar os outros antes de ser revogado, e aí resta o Kit. Papéis diferentes, ou exigir duas assinaturas, resolviam isto, mas uma casa com um só PC ficava bloqueada.
- Revogar só impede o futuro. O que esse PC já leu, leu.
- Um atacante na rede pode gastar um convite com 1000 tentativas. Não ganha nada, e faz-se outro.

---

## 9. Registo de auditoria encadeado

**Decisão** ([`audit.py`](../services/core/src/bastion_core/audit.py)). Cada entrada tem o SHA-256 do seu conteúdo **e** do hash da anterior, a começar em 64 zeros. Mudar uma entrada antiga parte todas as seguintes.

- **`GET /api/audit/verify` relê o disco**, numa ligação só de leitura, e recalcula tudo. Verificar a cópia em memória só provaria que a memória concorda consigo própria.
- **Compara também com a última entrada que o processo conhece**, e assim nota entradas recentes apagadas com o core a correr.
- **A entrada e o efeito vão na mesma transação** (`_all_or_nothing`). Não há ação sem registo, nem registo de algo que não aconteceu.
- **Exportar exige a assinatura de um PC emparelhado.** No CSV, as células que começam por um sinal de fórmula são neutralizadas.

**O que custa. Encadeado não quer dizer inalterável.** A cadeia não tem chave: quem escreve na base de dados pode reescrevê-la toda com hashes certos, com o core parado. O registo **deteta** adulteração parcial, não impede uma total.

**A defesa de hoje** é guardar fora da caixa o `head_hash` e o número de entradas, que vêm na verificação e no ficheiro exportado, e comparar mais tarde. **A evolução** seria assinar a ponta da cadeia nos computadores emparelhados sempre que a app abre, ou enviá-la para um destino só de acrescento.

**Porquê não uma Merkle tree?** Serve para provar que *uma* entrada pertence a um conjunto enorme sem o ler todo. Aqui lê-se sempre tudo, e são milhares de linhas.

---

## 10. Cópias com Restic e `backup.policy`

**Como corre.** Às 02:00 um timer põe **um trabalho assinado** na fila, como utilizador sem privilégios e sem rede, e o agente executa-o. Ao domingo, às 04:00, outro verifica a estrutura do repositório e lê 5% dos dados. O Restic cifra (AES-256) e deduplica. As bases de dados são copiadas com a ferramenta de cada uma, porque copiar o ficheiro de uma base de dados aberta dá uma cópia estragada.

**`backup.policy`: quantas cópias antigas ficam.** São três números: diárias (3–30), semanais (1–12) e mensais (1–12). Parece uma preferência, mas é vermelha, porque **baixar os números apaga cópias para sempre**.

Os mesmos limites são verificados em quatro sítios, e cada um defende de algo diferente:

| Onde | Defende de |
| :-- | :-- |
| App, [`retention.ts`](../apps/desktop/src/retention.ts) | erros de escrita; o título do cartão tem os números que se assinam |
| Core, `Retention` em [`models.py`](../services/core/src/bastion_core/models.py) | pedidos feitos à mão; só inteiros, sem campos a mais |
| Agente, [`backup_policy.py`](../services/agent/src/bastion_agent/backup_policy.py) | um core comprometido |
| Script, [`bastion-backup.sh`](../deploy/scripts/bastion-backup.sh) | um ficheiro editado ou danificado |

O script **nunca faz `source`** do ficheiro: seria executar como `root` o que lá estivesse. Compara-o, byte a byte, com a única forma aceite.

**Os 14 dias (B58).** Com 3/1/1, quem controlasse um PC emparelhado podia cifrar os ficheiros do dono e esperar: ao fim de três noites, todas as cópias eram dos ficheiros estragados. O `--keep-within 14d` passou a ir sempre no comando, fora do alcance da política. Um ataque destrutivo fica com um prazo de duas semanas para ser notado.

**Se o ficheiro estiver danificado** (`retention_damaged`):

- A cópia **faz-se**, mas não se apaga nenhuma antiga. Voltar sozinho a 7/4/6 podia apagar o que o dono escolheu guardar.
- O trabalho termina como falhado, sai o alerta e a app pede os números outra vez.
- Um ficheiro **ausente** é outra coisa: ninguém escolheu, e vale 7/4/6.

**O que custa:**

- Não limpar pode encher o disco. Um alerta de 85% avisa antes, e disco cheio tem remédio; cópia apagada não tem.
- O disco USB fica ligado à caixa, e quem tem `root` nela chega às cópias. Não há cópia fora de casa.
- Verificar 5% não prova que tudo está bom. Ao fim de muitas semanas a probabilidade de apanhar um erro persistente é alta, mas nunca certa.

**Ver as cópias e restaurar uma (`v1.16.0`).**

- **A lista segue o caminho das linhas das apps.** O script da cópia escreve-a onde só o `root` lê, o agente valida-a e deixa-a em `/run/bastion-agent`, e o core só a dá em `GET /api/backups/snapshots` a um PC emparelhado que assine o pedido. Diz em que dias alguém usou a caixa, por isso não está no `GET /api/state`. Não leva caminhos, nomes de máquina nem senhas.
- **`backup.restore` assina o ID.** São exatamente 8 caracteres hexadecimais, verificados pela app, pelo core, pelo agente e pelo script. Nenhum texto do pedido chega à shell, e um ID não é um caminho nem uma opção do `restic`.
- **Nunca por cima dos dados.** A cópia vai para `/srv/bastion/restores/<id>`, que só o `root` abre: primeiro para `.partial`, e só no fim ganha o nome. Uma que já lá esteja é recusada, para não apagar o que o dono lá mudou.
- **O que se restaura não é de confiança.** Uma app pode ter deixado nos dados um atalho para `/etc` ou um programa `setuid`. A pasta é montada com `nosymfollow,nosuid,nodev,noexec`; sem essa proteção o script recusa restaurar por ID.

**O que custa:** passar os dados da pasta para a app é um passo manual, com a app parada. Cada restauro ocupa espaço, sem cifra, até alguém o apagar por SSH. E um restauro grande segura os outros trabalhos, tal como uma cópia.

---

## 11. Métricas, alertas e diagnóstico em lista fechada

**Problema.** Estas três respostas leem-se sem assinatura, e o diagnóstico é feito para se enviar a outra pessoa. Filtrar o que é privado falha no dia em que alguém junta um campo.

**Decisão: construir em vez de filtrar.**

- **Métricas** ([`metrics.py`](../services/core/src/bastion_core/metrics.py)): um dicionário `METRICS` com 23 nomes. As etiquetas também são fechadas: serviço, gravidade e posição do disco, no máximo 16. Assim nenhum valor do agente cria séries novas no Prometheus.
- **Alertas** ([`alerts.py`](../services/core/src/bastion_core/alerts.py)): uma função pura do estado e da hora, com frases fixas.
- **Diagnóstico** ([`diagnostics.py`](../services/core/src/bastion_core/diagnostics.py)): preenchido campo a campo, a partir de modelos com tipos. Um teste tem a lista de todos os campos e falha quando aparece um novo, para alguém pensar nele.
- **O que não se sabe é omitido, nunca 0.** Um processador a 0 °C ou uma memória a 0% são mentiras que um gráfico mostra com ar sério.

**Exemplo, o espaço de cada app (depois da `v1.16.0`).** Quem decide o que está numa pasta é a app, que pode ter sido tomada. Por isso:

- **Conta o `du`, não o agente.** Não segue atalhos, não sai do disco da pasta e conta uma só vez um ficheiro com dois nomes.
- **Conta à parte e com fim.** Corre numa thread, de dez em dez minutos, com 60 segundos por app. O ciclo que executa os pedidos do dono nunca espera (B69). Se o tempo acabar não há número, nem sequer metade.
- **Arredonda a 1 MiB.** O número exato do cofre diria a toda a rede quando alguém guarda uma senha.
- **O disco USB mede-se por um descritor** que tem de estar noutro sistema de ficheiros. Se alguém o tirar nesse instante, não passa o disco da caixa pelo dele.

**O que custa:** o número pode ter dez minutos, e uma pasta montada noutro disco fica de fora.

**Exemplo, a temperatura (`v1.15.0`).** O agente só lê zonas térmicas que o Linux identifica como sendo do processador, e só aceita valores entre 0 e 125 °C. O core volta a validar em `cpu_temp()`, usada pelos alertas, pelas métricas e pelo diagnóstico. A app valida outra vez, e mostra «—» quando não sabe. Acima de 80 °C há aviso, acima de 90 °C é grave.

**O que custa:**

- Cada métrica nova obriga a mudar código, teste e documentação. É esse o objetivo.
- Uma caixa cujo sensor tenha outro nome não mostra temperatura, apesar de a ter.
- Se o agente morrer, as métricas guardam os últimos valores. É preciso olhar para `bastion_snapshot_age_seconds`, e há o alerta `readings_stale` ao fim de 10 minutos.

**As linhas das apps são outro caso.** São texto livre, que nenhuma lista fecha. Por isso o core retira segredos por padrões, o que é um filtro e **pode falhar**, e só as dá a um PC emparelhado que assine o pedido.

---

## 12. O assistente só propõe

O modelo corre na caixa (Ollama) e responde num JSON Schema fechado. O que ele «decide» entra por `propose_action`, a mesma porta de um clique na app, com as mesmas regras. Uma ação inventada não está no catálogo e é recusada.

**Prompt injection** não se resolve com um filtro de palavras. O filtro existe e apanha o óbvio; a defesa é o modelo **não ter autoridade**. A resposta dele também não aparece no cartão de aprovação: quem escreveu a pergunta influencia esse texto, e ele não pode servir de argumento ao lado do botão.

Sem Ollama, regras simples reconhecem os pedidos comuns. A caixa funciona sem IA.

---

## 13. Dados de versões anteriores

O estado do dono é um JSON na tabela `kv`. Não há migrações numeradas: cada campo novo tem um valor por defeito que quer dizer «não sei», e `_load_persisted_state` trata os poucos casos em que isso não chega.

| Vem de | O que lhe falta | O que o core faz |
| :-- | :-- | :-- |
| até `v1.10.1` | para onde vão as cópias (`last_target`) | procura a última escolha no registo de auditoria |
| até `v1.11` | o Syncthing | fica desligado, não «em baixo» |
| até `v1.13` | quem fez cada Kit (`made_by`) | com um só PC, foi esse |
| até `v1.14` | `retention` e `retention_damaged` | desconhecidos até o agente dizer |
| até `v1.15` | o orçamento e `last_restore` | fica desligado; sem restauros para mostrar |

Os testes usam **estados escritos por essas versões**, obtidos a correr o código de cada tag: [`saved_states.json`](../services/core/tests/saved_states.json) no core e [`boxStates.json`](../apps/desktop/src/boxStates.json) na app. Um estado antigo escrito à mão só prova o que o autor do teste se lembra.

**O que custa:**

- Mudar o nome de um campo perdia dados em silêncio, porque o Pydantic ignora os que não conhece. Há um teste que o impede.
- Voltar atrás nem sempre é neutro: o script da `v1.14.0` guarda 7/4/6, por isso apaga o que tiver sido guardado a mais.
- Um estado guardado com números fora dos limites impede o core de arrancar. Só lá os põe quem escreve na base de dados, mas é um limite conhecido: a caixa fica parada em vez de os ignorar.

---

## 14. Testes e CI

| Camada | O que prova |
| :-- | :-- |
| `pytest` do core e do agente, em Ubuntu 24.04 e 26.04 | regras, criptografia, ataques simulados, Restic verdadeiro |
| Vetores partilhados | Python, TypeScript e Rust assinam os mesmos bytes |
| Vitest | o que o dono vê, também diante de uma caixa hostil ou antiga |
| Ponta a ponta | a app contra um core a correr |
| `certified-stacks` | os contentores arrancam endurecidos, e a pontuação do `compose-guard` |
| Segurança | Bandit, ShellCheck e Gitleaks, com downloads verificados por SHA-256 |

As actions do GitHub estão fixadas por SHA e o `ci.yml` só tem `contents: read`. Uma tag pode ser mudada por quem controla a action; um SHA não.

**`concurrency` no [`ci.yml`](../.github/workflows/ci.yml):** um push novo no mesmo ramo cancela o run anterior. O custo é que os commits do meio ficam sem resultado. Por isso **uma tag só se faz num commit cujo próprio run acabou verde**. O `release.yml` não tem isto de propósito: cancelar uma publicação a meio podia deixá-la incompleta.

**O que o CI não prova:** um disco USB arrancado, uma noite inteira de timer e dois aparelhos a sincronizar. Estão no [guião para uma caixa real](TESTE_CAIXA_REAL.md).

---

## 15. Mapa de ficheiros

**`services/core/src/bastion_core/`**

| Ficheiro | Responsabilidade |
| :-- | :-- |
| `app.py` | endpoints, limites por minuto e ordem do middleware |
| `simulator.py` | o motor: catálogo, propor, aprovar, emparelhar, estado. Serve o modo real e a sandbox |
| `store.py` | SQLite, transações, HMAC da fila |
| `audit.py`, `audit_export.py` | cadeia, verificação, exportação |
| `crypto.py` | todas as mensagens que se assinam ou provam |
| `identity.py`, `tls.py`, `serve.py` | chave da caixa, respostas assinadas, TLS, fecho de ligações paradas |
| `hosts.py`, `limits.py` | DNS rebinding, tamanho dos pedidos, limites por endereço |
| `invitation.py`, `recovery.py`, `emergency_kit.py` | convites, Kits, PDF |
| `models.py`, `catalog.py` | tipos e validação, apps certificadas |
| `alerts.py`, `metrics.py`, `diagnostics.py`, `history.py` | o que a caixa diz de si |
| `app_logs.py` | retirar segredos das linhas das apps |
| `ai_copilot.py` | assistente |
| `scheduled_*.py` | o que os timers põem na fila |

**`services/agent/src/bastion_agent/`**

| Ficheiro | Responsabilidade |
| :-- | :-- |
| `daemon.py` | ciclo: fila (2 s), telemetria (15 s), linhas das apps (60 s) |
| `executor.py` | verificar, reclamar, executar, assinar o resultado |
| `templates.py` | stacks certificadas e donos dos dados |
| `collector.py` | medições, sem inventar as que faltam |
| `backup_policy.py` | ler e escrever os três números |
| `app_logs.py`, `report.py` | linhas das apps, relatório em Markdown |

**`apps/desktop/`**

| Ficheiro | Responsabilidade |
| :-- | :-- |
| `src-tauri/src/tls.rs` | única saída para a rede |
| `src-tauri/src/lib.rs` | chave do PC, um comando por finalidade, mDNS, guardar ficheiros |
| `src/trust.ts` | provas, nonces, verificação das respostas |
| `src/api.ts` | `send()`: nada sai sem chave e nada entra sem prova |
| `src/actions.ts`, `src/retention.ts` | catálogo e limites próprios da app |
| `src/Restores.tsx` | lista das cópias e pedido de restauro |
| `src/App.tsx` e componentes | ecrãs |

**`deploy/`**: provisioner, playbook Ansible, unidades e timers do systemd, scripts de cópia, restauro e verificação. **`catalog/`**: manifestos das seis apps.

**Ordem do middleware,** de fora para dentro: `TlsOnly` → cabeçalhos de segurança → CORS → `SignedResponses` → `HostFilter` → `BodyLimit` → rota. As recusas dos dois últimos ainda saem assinadas.

---

## 16. Trade-offs numa tabela

| Decisão | Alternativa | Porque esta | Quando mudava |
| :-- | :-- | :-- | :-- |
| Chave fixada | CA própria ou Let's Encrypt | nada para instalar ou renovar, funciona sem internet | acesso por browser ou domínio público |
| Scrypt e HMAC | PAKE | primitivas presentes em todo o lado | códigos mais curtos |
| SQLite como fila | Redis, socket | uma transação para fila, estado e registo | vários agentes |
| HMAC na fila | Ed25519 até ao agente | os timers não têm dono presente | é a próxima melhoria de fundo |
| Sondagem de 2 s | notificação | nenhuma porta aberta em `root` | trabalhos que precisem de ser imediatos |
| Cadeia sem âncora | assinatura ou serviço externo | deteta o caso comum sem dependências | exigência de não repúdio |
| Computadores todos iguais | papéis | uma casa com um PC não pode ficar presa | uso numa empresa |
| Catálogo fechado | qualquer compose | é o que torna possível provar o resto | nunca: é o produto |
| Estado em JSON | tabelas e migrações | um só dono, poucos dados | consultas sobre o estado |
| `simulator.py` com 1850 linhas | vários módulos | cresceu com a sandbox e partilha um lock | já devia estar dividido: emparelhar, aprovar e estado |

---

## 17. Perguntas prováveis e respostas curtas

**«Se eu comprometer o servidor web, o que ganho?»**
As ações do catálogo, porque o segredo da fila está lá. Não há shell, Docker nem root. Não há forma de apagar as cópias dos últimos 14 dias. É a limitação que eu resolvia a seguir, com o agente a verificar a assinatura do dono.

**«Porque não usaste certificados normais?»**
Não há nome público para certificar. O que interessa é falar com a mesma caixa de ontem, e para isso basta uma chave. O verificador ignora tudo o que não é a chave, de propósito, e o handshake do TLS 1.3 prova que o outro lado a tem.

**«Desligar a verificação do nome não é inseguro?»**
Seria, se confiasse em qualquer certificado de uma autoridade. Aqui só uma chave no mundo passa, e o nome não acrescenta nada.

**«Porquê assinar as respostas, se já há TLS?»**
O TLS prova com quem falo. A assinatura prova que esta resposta é a deste pedido. São duas verificações em código diferente, e uma falha numa não abre a outra. Reconheço que é defesa em profundidade e não uma necessidade.

**«O registo é imutável?»**
Não. É evidente à adulteração parcial. Quem tiver escrita e parar o core pode refazê-lo. Por isso se guarda o `head_hash` fora da caixa.

**«E se duas pessoas aprovarem ao mesmo tempo?»**
O core trata uma operação de cada vez e relê o estado dentro do lock. A segunda encontra a proposta já decidida. No agente, o `UPDATE … WHERE status='approved'` garante uma só execução.

**«O que acontece se faltar a luz a meio de uma cópia?»**
O Restic só regista um snapshot quando acaba, por isso o anterior fica intacto. O trabalho aparece como falhado no arranque seguinte e não se repete sozinho. A app mostra-o.

**«Porque é que mudar três números é uma ação vermelha?»**
Porque apaga cópias. O ataque que interessa não é ler os ficheiros, é estragá-los e esperar que as cópias boas caduquem.

**«A IA pode fazer alguma coisa sozinha?»**
Não. Escreve uma proposta, com os mesmos direitos de um desconhecido na rede: pedir.

**«Que erro teu te ensinou mais?»**
O B58. A política estava assinada, validada em quatro sítios e testada, e mesmo assim permitia destruir as cópias em três noites com números *válidos*. Validar a forma não chega: é preciso perguntar o que um atacante faz com valores corretos.

**«O que fazias diferente?»**
Três coisas: a assinatura do dono verificada pelo agente desde o início, a chave do PC no TPM e o motor do core dividido antes de chegar ao tamanho que tem.

**«Como sabes que funciona?»**
Por testes em cada camada, contentores arrancados no CI e estados antigos verdadeiros. O que **não** está provado é o comportamento em hardware físico, e há um guião para isso.
