# Guião de teste numa caixa real (`v1.16.0`)

Prova o que o CI não consegue: disco USB físico, exFAT, uma noite do timer, o playbook Ansible numa caixa completa, a sincronização entre dois aparelhos reais e a janela da app. Escrito para a `v1.16.0`.

**Ordem:** 1 a 7 de seguida, 8 fica a correr de noite, 9 a 16 no dia seguinte, 17 no fim. Os passos 3 a 11 são os da `v1.11.0`, que continuam por fazer numa caixa real. **Os passos 12 a 15 e o 17 são os da `v1.12.0`, e o que é novo na `v1.13.0`, na `v1.14.0`, na `v1.15.0` e na `v1.16.0` está no 16.** Só precisam do 1 e do 2. Cada passo diz o que é **esperado**: tudo o que for diferente é uma falha, mesmo que a app pareça bem.

## 0. Antes de começar

- **Onde:** uma VM ou uma máquina dedicada. Com a VM, passa-lhe o disco USB (*Dispositivos → USB*): arrancar o cabo do PC conta como arrancá-lo da caixa.
- **Nunca num servidor que já faça outras coisas:** o provisioner instala o Docker do Ubuntu, liga a firewall com as entradas fechadas e muda o DNS da máquina para libertar a porta 53.
- **Disco USB de 16 GB ou mais, sem nada importante.** É apagado duas vezes e arrancado a meio de uma escrita.
- **Se for uma VM, tira um snapshot** com ela desligada. No Windows, com o VirtualBox e o nome da tua VM:

```powershell
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" snapshot NOME-DA-VM take antes-1.16
```

Entra na caixa por SSH e usa sempre a mesma janela, porque os passos usam estas funções:

```bash
sudo -v
usb_restic() { sudo restic -r /media/bastion-usb/bastion-restic --password-file /etc/bastion/restic.key --no-cache "$@"; }
tamanho() { sudo du -sm "$1" 2>/dev/null | cut -f 1; }
ultima() { sudo cat /var/lib/bastion/backup-status.json; }
registo() { sudo journalctl -u bastion-agent --since "-60min" --no-pager | tail -n 15; }
api() { sudo curl -sS --tlsv1.3 --cacert /var/lib/bastion/box_tls.crt --resolve bastion.local:8420:127.0.0.1 "https://bastion.local:8420/api/$1"; }
avisos() { api alerts | python3 -c 'import json,sys; [print(a["severity"], a["code"], a["service"] or "-", a["value"]) for a in json.load(sys.stdin)["alerts"]]'; }
```

## 1. Instalar ou atualizar a caixa

Se já houver uma instalação:

```bash
sudo git -C /opt/bastion-os pull --ff-only
```

Se estiver vazia:

```bash
sudo git clone https://github.com/dev-profectus/bastion-os.git /opt/bastion-os
```

Nos dois casos:

```bash
sudo bash /opt/bastion-os/deploy/provision-appliance.sh
grep -m 1 '^version' /opt/bastion-os/services/core/pyproject.toml
systemctl is-active bastion-core bastion-agent
systemctl is-enabled bastion-backup.timer 'media-bastion\x2dusb.mount'
```

**Esperado:** `1.16.0` ou mais recente; `active` duas vezes; `disabled` e `enabled`.

**Se atualizaste uma caixa da `1.10.1`, da `1.11.0` ou da `1.12.0`**, abre a app antes de mudares alguma coisa:

- [ ] O teu computador continua emparelhado e não pede o código. O nome da caixa, os serviços e o destino das cópias são os mesmos.
- [ ] Um pedido que ficou por aprovar antes da atualização ainda se consegue confirmar.
- [ ] Em **Segurança**, a auditoria continua válida, com as entradas antigas.

Vê que versão do Ubuntu tens e aponta-a:

```bash
. /etc/os-release; echo "$PRETTY_NAME"; restic version; python3 --version
```

O CI já corre os testes do agente e um disco virtual em Ubuntu 24.04 e 26.04. Se a caixa tiver uma destas, passa ao passo 2. Se tiver outra, corre primeiro os testes nela. Usam pastas temporárias e não tocam nos teus dados:

```bash
sudo apt-get install -y sqlite3
git clone --depth 1 https://github.com/dev-profectus/bastion-os.git ~/bastion-teste
python3 -m venv ~/bastion-teste/.venv
~/bastion-teste/.venv/bin/pip install -q -e "$HOME/bastion-teste/services/agent[dev]"
(cd ~/bastion-teste/services/agent && ../../.venv/bin/pytest -q -rs)
```

**Esperado:** `240 passed`, sem `failed` nem `skipped`. Se falhar algum, para aqui.

## 2. App e emparelhamento

No Windows, a app tem de ser a do `main`: a `1.10.1` instalada não conhece as cópias automáticas. A partir da pasta do repositório:

```powershell
cd apps\desktop
```

```powershell
npm install
```

```powershell
npm run tauri dev
```

- [ ] A app encontra a caixa sozinha. Se pedir o código, é o que o provisioner mostrou.
- [ ] No assistente inicial, escolhe Nextcloud, monitor e **Disco USB Externo**. O destino «cloud» já não aparece. A **Sincronização de Pastas** aparece desligada: deixa-a assim.
- [ ] O Kit de Emergência abre em PDF e a página inicial mostra os serviços a funcionar.

Numa caixa que já estava configurada, instala o monitor e confirma o **Destino** no cartão das cópias.

## 3. Disco em ext4

Liga o disco e descobre qual é. **O segundo comando apaga a partição que lhe deres**: confirma o tamanho e o modelo, e troca `sdX1`.

```bash
lsblk -o NAME,TRAN,SIZE,FSTYPE,LABEL,MODEL
sudo mkfs.ext4 -L bastion-usb /dev/sdX1
```

Desliga o cabo, volta a ligá-lo e espera uns segundos:

```bash
findmnt /media/bastion-usb
sudo ln -s /etc/hostname /media/bastion-usb/atalho
sudo cat /media/bastion-usb/atalho
sudo rm /media/bastion-usb/atalho
```

**Esperado:** montado sozinho, com `nosuid,nodev,noexec` e `nosymfollow`; o `cat` falha com `Too many levels of symbolic links`. Ao fim de um minuto, a app mostra o disco como **ligado**.

## 4. Primeira cópia, verificação e restauro

```bash
date | sudo tee /srv/bastion/apps/teste-canario.txt
```

Na app: **Fazer Cópia Agora** → **Confirmar (1 Clique)**.

- [ ] O botão de confirmar fica apagado cerca de 1 segundo e só depois aceita o clique.
- [ ] Aparece «A copiar…» e, no fim, «Última cópia: … · Disco USB».

Depois: **Verificar Cópias** → confirmar. **Esperado:** «Última verificação: … · ok». Na caixa:

```bash
ultima
sudo bastion-restore.sh
sudo cmp /srv/bastion/apps/teste-canario.txt /srv/bastion/restores/latest/srv/bastion/apps/teste-canario.txt && echo IGUAL
```

**Esperado:** `"target": "usb"`, `"last_status": "healthy"`, `restore OK` e `IGUAL`.

## 5. Arrancar o disco a meio de uma cópia

É o passo mais importante (B24). Prepara dados novos e guarda o estado de antes:

```bash
sudo head -c 4G /dev/urandom | sudo tee /srv/bastion/apps/teste-grande > /dev/null
ultima > ~/antes.json
tamanho /var/lib/bastion/backups > ~/antes.mb
```

Corre isto **antes** de pedires a cópia. Avisa-te quando já há dados a meio:

```bash
inicio="$(tamanho /media/bastion-usb/bastion-restic)"
until [ "$(tamanho /media/bastion-usb/bastion-restic)" -gt $((inicio + 300)) ]; do sleep 1; done; echo ">>> ARRANCA O CABO AGORA"
```

Na app: **Fazer Cópia Agora** → confirmar. Quando o aviso aparecer, arranca o cabo. Não o voltes a ligar até a app dizer que falhou.

O restic insiste antes de desistir: conta com alguns minutos no Ubuntu 24.04 e com 15 a 30 no 26.04. Até lá a app mostra «A copiar…» e as outras ações esperam. Aponta quanto demorou.

```bash
findmnt /media/bastion-usb || echo "nao montado"
sudo ls -A /media/bastion-usb | wc -l
ultima | diff ~/antes.json - && echo "ultima copia boa: a mesma"
echo "disco da caixa: $(cat ~/antes.mb) MB antes, $(tamanho /var/lib/bastion/backups) MB agora"
registo
```

**Esperado:**
- [ ] App: «A última cópia falhou. O disco USB não estava ligado…», com a data da última cópia boa.
- [ ] `nao montado`, `0` ficheiros na pasta, `a mesma`, e o disco da caixa igual, com 1 ou 2 MB de diferença no máximo.

**Falha grave** se a pasta tiver ficheiros ou se a app disser que a cópia ficou feita.

Volta a ligar o disco e pede outra cópia:

```bash
findmnt /media/bastion-usb
usb_restic check
```

**Esperado:** monta sozinho, a cópia acaba bem e o `check` diz `no errors were found`.

## 6. Sem o disco

Desliga o cabo e pede uma cópia na app.

- [ ] Falha em segundos, com «O disco USB não estava ligado».
- [ ] `sudo bastion-restore.sh` recusa: `The last backup went to the USB drive, which is not connected`.
- [ ] `tamanho /var/lib/bastion/backups` não cresce: nada foi para o disco da caixa.

Volta a ligar o disco.

## 7. Um serviço avariado

O monitor fica parado, como se tivesse encravado:

```bash
sudo docker pause bastion-uptime-kuma
date | sudo tee /srv/bastion/apps/teste-canario.txt
```

Pede uma cópia na app e, quando acabar:

```bash
usb_restic snapshots --compact
usb_restic dump latest /srv/bastion/apps/teste-canario.txt
sudo docker unpause bastion-uptime-kuma
```

- [ ] App: «Os dados de um dos serviços não foram copiados, o resto foi…».
- [ ] A cópia mais recente tem a etiqueta `incomplete` e o `dump` mostra a data que acabaste de escrever.
- [ ] Depois do `unpause`, uma nova cópia acaba bem e a mensagem desaparece.

## 8. Uma noite inteira

Na app: **Ligar Cópias Automáticas**. O cartão tem de dizer «**Ligar** as cópias automáticas (todas as noites)». Confirma e faz um ensaio, que pede a cópia tal como o timer:

```bash
systemctl list-timers bastion-backup.timer --no-pager
sudo systemctl start bastion-backup.service
sudo journalctl -u bastion-backup.service --since "-5min" --no-pager | grep Queued
```

**Esperado:** próxima execução entre as 02:00 e as 03:00, uma linha `Queued sched-…` e a cópia a começar na app.

Deixa a caixa e o disco ligados. **De manhã:**

```bash
sudo journalctl -u bastion-backup.service --since 01:55 --no-pager | grep -E "Queued|already|Nobody"
ultima
usb_restic snapshots --compact | tail -n 5
```

- [ ] `last_snapshot_at` é dessa noite (a hora está em UTC).
- [ ] Em **Segurança**, a cópia aparece com «(agendada)».

**Opcional, noutra noite:** desliga a caixa antes das 02:00 e liga-a de manhã. A cópia tem de começar em menos de uma hora.

## 9. Disco em exFAT

No Windows, com o disco ligado, abre a **Gestão de Discos**, apaga a partição e cria uma nova em **exFAT** com o nome `bastion-usb`. Liga-o à caixa:

```bash
findmnt -no FSTYPE,OPTIONS /media/bastion-usb || modinfo -n exfat
```

**Esperado:** `exfat`, com as mesmas quatro opções do passo 3. Se não montar e o `modinfo` falhar, o Ubuntu não trouxe o módulo exFAT: aponta-o, porque o README promete que funciona.

- [ ] Uma cópia, uma verificação e um `sudo bastion-restore.sh` acabam bem.
- [ ] Arranca o cabo a meio de outra cópia, como no passo 5. O resultado tem de ser o mesmo.

## 10. A janela da app

Com a app aberta no início e o rato parado, faz de «outro aparelho da rede» a partir da caixa:

```bash
curl -sS --tlsv1.3 --cacert /var/lib/bastion/box_tls.crt --resolve bastion.local:8420:127.0.0.1 \
  -H 'Content-Type: application/json' -d '{"action":"backup.schedule","params":{"enabled":false}}' \
  https://bastion.local:8420/api/actions/propose
```

- [ ] O cartão aparece sozinho em cerca de um minuto e diz «**Desligar** as cópias automáticas».
- [ ] O botão de confirmar aparece apagado durante cerca de 1 segundo. Escolhe **Cancelar**.
- [ ] No assistente, sem o modelo local: «desliga as cópias automáticas» propõe desligar, e «as cópias automáticas estão ligadas?» pergunta e não propõe nada.
- [ ] Em **Segurança**, «Guardar para Ler (Markdown)» grava em Transferências. Abre o ficheiro: não pode ter nomes, endereços nem chaves.

## 11. Playbook Ansible

O playbook **não instala uma caixa vazia** nem atualiza o código: isso é com o provisioner. Copia os scripts de cópias que vêm com o código da caixa, repõe as unidades e reinicia os dois serviços quando algo mudou. O teste apaga a unidade do disco, estraga um script e vê se o playbook repõe tudo:

```bash
sudo apt-get install -y ansible-core
printf '[bastion_boxes]\nlocalhost ansible_connection=local\n' > ~/caixa.ini
sudo systemctl disable --now 'media-bastion\x2dusb.mount'
sudo rm '/usr/local/lib/systemd/system/media-bastion\x2dusb.mount'
echo '# estragado' | sudo tee /usr/local/sbin/bastion-backup.sh
systemctl show -p MainPID --value bastion-agent bastion-core
ansible-playbook -i ~/caixa.ini --ask-become-pass /opt/bastion-os/deploy/ansible/playbook.yml
systemctl is-enabled 'media-bastion\x2dusb.mount'
sudo cmp /opt/bastion-os/deploy/scripts/bastion-backup.sh /usr/local/sbin/bastion-backup.sh && echo reposto
systemctl show -p MainPID --value bastion-agent bastion-core
ansible-playbook -i ~/caixa.ini --ask-become-pass /opt/bastion-os/deploy/ansible/playbook.yml
```

**Esperado:** `failed=0` nas duas vezes, `enabled`, `reposto`, dois números diferentes dos de antes, e `changed=0` na segunda. Depois de voltares a ligar o cabo, o disco monta sozinho.

## 12. Syncthing

Na página inicial da app, instala a **Sincronização de Pastas** e confirma. Quando aparecer a funcionar, na caixa:

```bash
sudo docker port bastion-syncthing
sudo ss -Hltn 'sport = :8384 or sport = :22000'
sudo docker inspect -f '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.State.Health.Status}}' bastion-syncthing
```

**Esperado:** só `8384/tcp -> 127.0.0.1:8384`; uma única linha, em `127.0.0.1:8384`; `10003:10003 true [ALL] healthy`.

**Falha grave** se aparecer `0.0.0.0` ou a porta `22000`.

**A palavra-passe primeiro.** Fecha as outras páginas do browser, abre o túnel no Windows e deixa essa janela aberta. Troca `UTILIZADOR` e `CAIXA`:

```powershell
ssh -L 8384:127.0.0.1:8384 UTILIZADOR@CAIXA
```

Abre `http://localhost:8384` e define o utilizador e a palavra-passe em **Actions → Settings → GUI**.

- [ ] Ao recarregar, a página pede a palavra-passe.
- [ ] De outro aparelho da rede, `http://CAIXA:8384` não abre.

**Dois aparelhos.** Instala o Syncthing noutro computador ou telemóvel, adiciona cada um no outro pelo ID e cria na caixa a pasta `/var/syncthing/Teste`, partilhada com ele. O primeiro contacto pode demorar alguns minutos: é a caixa que liga.

```bash
sudo docker exec bastion-syncthing sh -c 'date > /var/syncthing/Teste/da-caixa.txt'
sudo ls -ln /srv/bastion/apps/syncthing/data/Teste
```

- [ ] `da-caixa.txt` aparece no outro aparelho, e um ficheiro criado lá aparece na caixa, com dono `10003`.
- [ ] Aponta se a ligação é direta ou por relay: está na página, em **Remote Devices → Connection Type**.

**Na cópia.** Com o disco USB ligado, pede uma cópia na app e, quando acabar:

```bash
usb_restic ls latest /srv/bastion/apps/syncthing/data --recursive > ~/syncthing.txt
grep -E 'config/(cert\.pem|key\.pem|config\.xml)$|Teste/da-caixa\.txt$' ~/syncthing.txt
grep -c 'config/index-' ~/syncthing.txt
```

**Esperado:** as quatro linhas dos ficheiros e, no fim, `0`: o índice fica de fora.

**Remover e voltar a instalar,** na app. O ID em **Actions → Show ID** tem de ser o mesmo, e os ficheiros também.

## 13. Avisos

O agente olha para os serviços de 15 em 15 segundos e a app pergunta à caixa de minuto a minuto. Espera um minuto antes de dar algo por errado. Começa por ver o que já há:

```bash
avisos
```

Com uma cópia recente e verificada, não aparece nada. Uma linha `backup_…` ou `verify_…` é verdadeira se ainda não fizeste esse passo.

**Um serviço que cai:**

```bash
sudo docker kill bastion-uptime-kuma
sleep 30; avisos
```

- [ ] `critical service_down uptime-kuma None`.
- [ ] App: o título passa a «A tua caixa precisa de atenção» e, nos **Avisos da Caixa**, aparece «**Grave:** … está ligado mas não está a funcionar».
- [ ] O botão **Reiniciar** desse aviso cria um cartão e não reinicia nada sozinho. Ao confirmar, o serviço volta e o aviso desaparece.

**Desligado não é caído.** Remove o monitor na app: não pode aparecer nenhum aviso sobre ele. Volta a instalá-lo.

**O Docker não arranca** (B34). O `mask` impede que o agente o volte a ligar ao reiniciar. Se o DNS da casa for o da caixa, a rede fica sem ele durante este teste:

```bash
sudo systemctl mask --runtime --now docker.socket docker.service
sudo systemctl restart bastion-agent
systemctl is-active docker; sleep 30; avisos
sudo systemctl unmask --runtime docker.socket docker.service
sudo systemctl start docker.socket docker.service
sleep 60; avisos
```

- [ ] `inactive` e, na primeira lista, uma linha `service_down` por cada serviço ligado e nenhuma pelos desligados. Na segunda lista, nenhuma.

**O agente para:**

```bash
sudo systemctl stop bastion-agent
sleep 660; avisos
sudo systemctl start bastion-agent
```

- [ ] `warning readings_stale`, com 11 minutos ou perto disso, e a app a dizer que as leituras pararam. Desaparece depois do arranque.

**Disco cheio, só numa VM.** Ocupa o disco dos serviços até cerca de 90%:

```bash
read -r usado livre < <(sudo df -BM --output=used,avail /srv/bastion/apps | tail -n 1 | tr -d M)
falta=$(( (usado + livre) * 90 / 100 - usado )); echo "$falta MB"
[ "$falta" -gt 0 ] && sudo fallocate -l "${falta}M" /srv/bastion/apps/teste-cheio
sleep 30; avisos; sudo df -h /srv/bastion/apps
sudo rm -f /srv/bastion/apps/teste-cheio
```

- [ ] `warning disk_full` com um valor perto de 90, igual ao `Use%` do `df` com 1 ponto de diferença no máximo, e a mesma percentagem na app.

## 14. Alertas e métricas por TLS

```bash
api metrics > ~/metricas.txt
grep -v '^#' ~/metricas.txt
grep -v '^#' ~/metricas.txt | grep -vE '^bastion_[a-z_]+(\{(service|severity|disk)="[a-z0-9-]+"\})? [0-9.e+-]+$' | wc -l
sudo curl -sS -o /dev/null -D - --tlsv1.3 --cacert /var/lib/bastion/box_tls.crt --resolve bastion.local:8420:127.0.0.1 https://bastion.local:8420/api/metrics | grep -iE '^(HTTP|cache-control|x-content-type)'
```

- [ ] `0` linhas fora do formato, `200`, `no-store` e `nosniff`.
- [ ] `bastion_service_up` é `1` nos serviços que vês a funcionar. `bastion_disk_used_percent`, `bastion_uptime_seconds` e `bastion_snapshot_age_seconds` fazem sentido.
- [ ] Nada no ficheiro é teu: nem o nome da caixa, nem o do disco, nem endereços.

Sem TLS, ou sem o certificado da caixa, não pode haver resposta:

```bash
curl -sS -m 5 http://127.0.0.1:8420/api/metrics; echo "codigo $?"
curl -sS -m 5 https://127.0.0.1:8420/api/metrics; echo "codigo $?"
```

**Esperado:** nenhuma métrica e um código diferente de `0` nas duas.

**CPU a sério.** Compara em repouso, com todos os núcleos ocupados, e outra vez em repouso:

```bash
cpu() { api metrics | grep '^bastion_cpu_percent'; }
cpu
for _ in $(seq "$(nproc)"); do timeout 60 sh -c 'while :; do :; done' & done
sleep 45; cpu; wait
sleep 45; cpu
```

**Esperado:** baixo, perto de 100, e baixo outra vez. A app mostra o mesmo.

**Um atalho na pasta do core** (B33). O agente não pode publicar um ficheiro do root:

```bash
echo '{"target": "canario"}' | sudo tee /root/canario.json > /dev/null
sudo mv /var/lib/bastion/backup-status.json /var/lib/bastion/backup-status.guardado
sudo ln -s /root/canario.json /var/lib/bastion/backup-status.json
sleep 30; sudo grep -c canario /var/lib/bastion/snapshot.json
sudo rm /var/lib/bastion/backup-status.json /root/canario.json
sudo mv /var/lib/bastion/backup-status.guardado /var/lib/bastion/backup-status.json
```

**Esperado:** `0`. Se nunca fizeste uma cópia, os dois `mv` falham e podes ignorá-los.

## 15. O painel da app

São precisos dois avisos de gravidade diferente. Enche o disco como no passo 13, mas sem o último comando, e para o monitor com `sudo docker kill bastion-uptime-kuma`. No fim, apaga `/srv/bastion/apps/teste-cheio` e reinicia o monitor. Sem uma VM, repete só a paragem do monitor.

- [ ] O mais grave está em cima, e cada um diz por palavras se é **Grave**, **Atenção** ou **Para saber**.
- [ ] O painel fica por baixo dos cartões de aprovação. Um aviso que aparece não mexe num cartão que já lá estava.
- [ ] Em inglês, os avisos e o botão mudam de língua.
- [ ] Só com o teclado: a tecla Tab chega ao botão **Reiniciar** e Enter cria o cartão.
- [ ] Com o Narrador do Windows (`Ctrl+Win+Enter`), um aviso novo é anunciado uma vez, e não se repete a cada minuto.
- [ ] No assistente, sem o modelo local: «reinicia a Nextcloud» propõe reiniciar os ficheiros.

## 16. Histórico e registos

Com a caixa ligada há mais de uma hora:

```bash
api 'metrics/history?hours=24' | python3 -m json.tool | tail -n 12
sudo python3 -c "import sqlite3; print(sqlite3.connect('file:/var/lib/bastion/core.db?mode=ro', uri=True).execute('SELECT COUNT(*) FROM metric_samples').fetchone()[0])"
api apps/vaultwarden/logs; echo
sudo stat -c '%a %U:%G %n' /run/bastion-agent /run/bastion-agent/logs.json
```

- [ ] As amostras só têm datas e percentagens. O número de linhas nunca passa de `288`, nem ao fim de dois dias.
- [ ] Os registos pedidos assim, sem assinatura, são recusados: `Only a paired computer can read the logs`.
- [ ] A pasta é `750 root:bastion` e o ficheiro `640 root:bastion`.
- [ ] Na app, as três linhas batem certo com o que a caixa fez. Uma hora com ela desligada é uma falha na linha, e não uma linha reta.

**Segredos nos registos** (B42 a B46). Faz a Nextcloud escrever endereços inventados e espera que o agente os recolha:

```bash
for p in s/CanarioSemDigit 'x?token=canario1' 'pw=canario2' '-----BEGIN' status.php; do curl -s -o /dev/null "http://127.0.0.1:8082/$p"; done
sudo docker logs --tail 20 bastion-nextcloud 2>&1 | grep -ci canario
sleep 70
```

- [ ] O comando diz `3`. Se disser `0`, a Nextcloud não escreve os pedidos, e este teste não prova nada.
- [ ] Na app, em **Ver registos** dos ficheiros, não aparece «canario». A linha de `status.php`, depois da que tem `BEGIN`, continua lá.
- [ ] Os registos das cinco apps leem-se bem. Procura neles o teu nome, o teu email e as tuas palavras-passe: qualquer palavra-passe é uma falha.

**A janela** (B49), com um pedido por aprovar na página inicial:

- [ ] Com os registos abertos, carrega em **Atualizar**, clica fora da janela e usa a tecla Tab: o foco nunca chega à página de trás. Escape fecha.
- [ ] Ao fechar, o botão de aprovar só funciona um segundo depois.

### Computadores e registo de auditoria (`v1.14.0`)

Na página **Segurança**:

- [ ] **Computadores Emparelhados** mostra este computador, com a data certa, e diz que é o único. Não há botão **Revogar**.
- [ ] `api devices` e `api audit/export`, na caixa, são recusados: `Only a paired computer can…`.
- [ ] Guarda o registo de auditoria duas vezes em CSV: ficam dois ficheiros nas Transferências. No Excel, a última linha diz `integrity.sha256` e `valid`, e não há avisos de fórmulas.

Com um segundo computador na mesma rede, ou uma VM com a app:

- [ ] No primeiro, **Adicionar computador** mostra um código `ADD-…`. No segundo, escreve-o em vez do código da caixa: aparece **Confirma no outro computador** e uma impressão digital.
- [ ] Em poucos segundos o pedido aparece no topo da app do primeiro, com a **mesma** impressão digital. Aprova: o segundo abre a página inicial sozinho.
- [ ] Escrever o mesmo código num terceiro computador, ou outra vez, é recusado.
- [ ] No segundo, reinicia uma aplicação. Em `api audit`, essa aprovação tem o `signed_by` do segundo.
- [ ] Repete com outro código e **Cancelar** no primeiro: o segundo diz que o pedido terminou sem acesso.
- [ ] No segundo, cria um Kit de Emergência novo e guarda-o. Depois do passo seguinte, recuperar a caixa com esse Kit tem de ser recusado, e a app do primeiro pede um Kit novo.
- [ ] No primeiro, **Revogar** o segundo. A app dele avisa que já não controla a caixa, e o que tentar aprovar é recusado.

### Temperatura e cópias que ficam (`v1.15.0`)

Corre primeiro o provisioner.

**Temperatura.** Na caixa:

```bash
paste <(cat /sys/class/thermal/thermal_zone*/type) <(cat /sys/class/thermal/thermal_zone*/temp)
api metrics | grep cpu_temp
```

- [ ] O valor é o do sensor do processador (`x86_pkg_temp` num N100) a dividir por mil, com um ou dois graus de diferença. A app mostra o mesmo em **Temp. CPU**.
- [ ] Numa VM sem sensor, a app mostra «—» e o segundo comando não diz nada.
- [ ] Se a caixa aquecer a sério, acima de 80 °C há um aviso **Atenção** e acima de 90 °C um **Grave**. Não a tapes para o provocar.

**Cópias que ficam.** Usa o disco de teste, já com uma cópia feita:

- [ ] Em **Alterar quantas ficam**, 2 diárias ou 13 semanais não se conseguem pedir.
- [ ] Pede 30, 12 e 12. O cartão é vermelho, tem os três números no título e diz que as dos últimos 14 dias ficam sempre e que as outras, se os números não as guardarem, são apagadas de vez. Depois de aprovares, a app passa a mostrar os números novos em poucos segundos.

```bash
sudo cat /etc/bastion/backup-policy.conf
sudo stat -c '%a %U' /etc/bastion/backup-policy.conf
echo estragado | sudo tee /etc/bastion/backup-policy.conf
```

- [ ] O ficheiro tinha os três números e era `600 root`.
- [ ] Com ele estragado, a app diz que não consegue ler quantas cópias deve guardar, também nos **Avisos da Caixa**. **Fazer Cópia Agora** faz a cópia, acaba com erro e não apaga nenhuma das anteriores.
- [ ] Ao pedires os números outra vez e aprovares, o aviso desaparece e a cópia seguinte acaba bem.

Antes de voltares à `v1.14.0`, lembra-te de que o script dela guarda sempre 7, 4 e 6: a cópia seguinte apaga as que passarem disso.

### Escolher uma cópia e restaurá-la (`v1.16.0`)

Corre o provisioner outra vez e faz duas cópias na app, mudando o canário entre elas:

```bash
findmnt -no OPTIONS --mountpoint /srv/bastion/restores
echo primeira | sudo tee /srv/bastion/apps/teste-canario.txt
```

Faz a primeira cópia, corre `echo segunda | sudo tee /srv/bastion/apps/teste-canario.txt`, e faz a outra. Em **Ver e restaurar cópias**:

- [ ] O `findmnt` mostrou `nosuid`, `nodev`, `noexec` e `nosymfollow`.
- [ ] Aparecem as duas, a mais recente em cima, com a hora certa e as aplicações que tens. As de antes da atualização dizem que a caixa não anotou as aplicações.
- [ ] Na de baixo, **Restaurar à Parte**: o cartão mostra o mesmo ID da linha e diz que os dados atuais não mudam. Pede as duas confirmações.
- [ ] No fim aparece «Último restauro: … · feito», e a linha passa a «Já restaurada» até um minuto depois.

Com esse ID no lugar de `ID`:

```bash
sudo cat /srv/bastion/restores/ID/srv/bastion/apps/teste-canario.txt /srv/bastion/apps/teste-canario.txt
sudo stat -c '%a %U' /srv/bastion/restores/ID
sudo bastion-restore.sh ID; echo "código $?"
sudo bastion-restore.sh ../../etc; echo "código $?"
```

**Esperado:** `primeira` e depois `segunda`; `700 root`; código 6; código 2. **Falha grave** se o canário da app tiver voltado a `primeira`.

- [ ] Sem o disco ligado, restaurar a outra acaba com «sem acesso às cópias», e não fica nenhuma pasta com o ID dela.

### Orçamento familiar (`v1.16.0`)

Instala o **Orçamento Familiar** na página inicial e confirma. Na caixa:

```bash
sudo docker port bastion-actual-budget
sudo docker inspect -f '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.State.Health.Status}}' bastion-actual-budget
```

**Esperado:** só `5006/tcp -> 127.0.0.1:8085`, e `10004:10004 true [ALL] healthy`. Fecha as outras páginas do browser e, no Windows:

```powershell
ssh -L 8085:127.0.0.1:8085 UTILIZADOR@CAIXA
```

- [ ] `http://localhost:8085` pede uma palavra-passe nova. Define-a, cria um orçamento e escreve um movimento.
- [ ] De outro aparelho da rede, `http://CAIXA:8085` não abre.
- [ ] Depois de removeres e voltares a instalar na app, a palavra-passe é a mesma e o movimento continua lá.
- [ ] Depois de uma cópia, `usb_restic ls latest --recursive | grep actual-budget/data/backup` mostra `account.sqlite`.

### Espaço das apps e do disco USB (depois da `v1.16.0`)

Só com uma caixa feita a partir do `main`. A `v1.16.0` não tem estes números. Com o disco USB ligado:

```bash
api metrics | grep -E '^bastion_(service_disk_bytes|backup_usb_used_percent)'
sudo du -sx --block-size=1M /srv/bastion/apps/*
df -h /media/bastion-usb
```

- [ ] Cada app instalada tem um número, que é o do `du` arredondado para cima ao MiB. Pode ter até dez minutos de atraso.
- [ ] `bastion_backup_usb_used_percent` é o `Use%` do `df`, com 1 ponto de diferença no máximo.
- [ ] Na app, o cartão de cada serviço diz **Espaço no disco da caixa**, e o das cópias tem a barra do disco USB com a mesma percentagem.
- [ ] Com o disco desligado, a barra e a métrica desaparecem em menos de um minuto.

**Disco USB quase cheio.** Só num disco de teste:

```bash
read -r usado livre < <(sudo df -BM --output=used,avail /media/bastion-usb | tail -n 1 | tr -d M)
falta=$(( (usado + livre) * 90 / 100 - usado )); echo "$falta MB"
[ "$falta" -gt 0 ] && sudo fallocate -l "${falta}M" /media/bastion-usb/teste-cheio
sleep 30; avisos
sudo rm -f /media/bastion-usb/teste-cheio
```

- [ ] `warning usb_disk_full` perto de 90, e a barra amarela na app. Em exFAT o `fallocate` pode falhar: usa `sudo dd if=/dev/zero of=/media/bastion-usb/teste-cheio bs=1M count="$falta"`.

**Restauro cortado a meio** (B67). Pede um restauro grande na app e desliga a caixa da corrente enquanto corre. Depois de ligar:

```bash
sudo ls -A /srv/bastion/restores
```

- [ ] `.partial` já lá não está, ou desaparece em poucos minutos.

## 17. Reposição de fábrica

**Só numa VM com snapshot**, e com o Syncthing instalado e as cópias automáticas ligadas. Tira o acesso aos computadores emparelhados. Na app, pede ao assistente «reposição de fábrica» e aprova. Na caixa:

```bash
sleep 30
sudo docker ps --format '{{.Names}}'
systemctl is-enabled bastion-backup.timer
sudo ls /srv/bastion/apps/syncthing/data
```

- [ ] `bastion-syncthing` já não está a correr, o timer diz `disabled` e as pastas continuam lá.
- [ ] A app volta ao emparelhamento.

Os outros serviços e todos os dados ficam: uma reposição não apaga o disco. Antes de dares a caixa a alguém, apaga-o.

## 18. Limpar

O restauro deixa as palavras-passe dos serviços, sem cifra, em `/srv/bastion/restores`. Vê o que lá está e apaga-o:

```bash
sudo rm -f /srv/bastion/apps/teste-canario.txt /srv/bastion/apps/teste-grande
sudo ls /srv/bastion/restores
sudo rm -rf /srv/bastion/restores/latest  # e cada pasta com o ID de uma cópia
rm -rf ~/bastion-teste ~/antes.json ~/antes.mb ~/caixa.ini ~/syncthing.txt ~/metricas.txt
```

O ficheiro grande continua nas cópias do disco de teste: formata-o antes de o usares a sério. Na VM, podes repor o snapshot `antes-1.16`.

## Resultados

| Passo | O que prova | Bloqueia a `v1.16.0`? | Resultado |
| :-: | :-- | :-: | :-- |
| 1 | Instalar ou atualizar (Ubuntu: …) | Sim | |
| 2 | Emparelhar e configurar | Sim | |
| 3 | O disco monta sozinho e sem atalhos | Sim | |
| 4 | Copiar, verificar e restaurar | Sim | |
| 5 | Disco arrancado a meio (tempo até falhar: …) | Sim | |
| 6 | Sem disco, sem cópia | Sim | |
| 7 | Um serviço avariado não impede o resto | Sim | |
| 8 | Uma noite inteira | Sim | |
| 9 | exFAT | Só se o README continuar a prometê-lo | |
| 10 | Cartões, assistente e diagnóstico | Sim | |
| 11 | Playbook | Não | |
| 12 | Syncthing: só na caixa, dois aparelhos e cópia (ligação: …) | Sim | |
| 13 | Avisos: serviço, Docker, agente e disco | Sim | |
| 14 | Alertas e métricas por TLS, CPU e atalho do core | Sim | |
| 15 | Painel, teclado e Narrador | Sim, exceto o Narrador | |
| 16 | Histórico, registos sem segredos, segundo computador, exportação, temperatura, cópias que ficam, restauro escolhido, orçamento e, só no `main`, o espaço das apps e do disco USB | Sim | |
| 17 | Reposição de fábrica | Sim | |

**Se algo falhar**, guarda a versão do Ubuntu, o passo, o texto que a app mostrou, o diagnóstico em Markdown e a saída de `registo`. Lê o `registo` antes de o partilhares, porque pode ter nomes de ficheiros. Nunca partilhes `/etc/bastion/` (chave das cópias, código e segredo da caixa).
