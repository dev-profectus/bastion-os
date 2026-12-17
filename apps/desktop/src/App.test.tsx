import { render, screen, waitFor } from "@testing-library/react";
import { vi } from "vitest";
import App from "./App";

const mockState = {
  version: "0.1.0",
  mode: "sandbox",
  box_name: "Bastion Casa",
  box_fingerprint: "SHA256:DEMO",
  language: "pt",
  paired: false,
  wizard_completed: false,
  emergency_kit_printed: false,
  paired_devices: [],
  hardware: {
    profile: "Intel N100",
    cpu_percent: 4.0,
    cpu_temp_c: 40,
    ram_total_mb: 16384,
    ram_used_mb: 620,
    ollama_loaded: false,
    ollama_model: "llama3.2:3b",
    raid_status: "HEALTHY (RAID-1)",
    disks: [],
    usb_backup_connected: false,
    usb_backup_label: null,
  },
  apps: {},
  backup: {
    target: "none",
    last_snapshot_at: null,
    last_status: "never",
    encrypted_aes256: true,
    snapshots_count: 0,
  },
  pending_actions: [],
  alerts: [],
};

test("renders 3-step zero-jargon welcome wizard on first boot", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string) => {
      if (url.endsWith("/api/state")) {
        return Promise.resolve(new Response(JSON.stringify(mockState), { status: 200 }));
      }
      if (url.endsWith("/api/audit")) {
        return Promise.resolve(
          new Response(JSON.stringify({ chain_valid: true, count: 0, events: [] }), { status: 200 })
        );
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            reachable: false,
            url: "http://127.0.0.1:11434",
            model: "llama3.2:3b",
            keep_alive: "2m",
            ram_when_loaded_mb: 2800,
          }),
          { status: 200 }
        )
      );
    })
  );

  render(<App />);
  await waitFor(() => {
    expect(screen.getByText("Bem-vindo ao Bastion")).toBeTruthy();
  });
  expect(screen.getByText("1. Reconhecer a Tua Caixa")).toBeTruthy();
});

test("says disk health is not measured instead of showing a verdict", async () => {
  const state = {
    ...mockState,
    mode: "live",
    paired: true,
    wizard_completed: true,
    hardware: {
      ...mockState.hardware,
      cpu_percent: null,
      cpu_temp_c: null,
      raid_status: "UNKNOWN",
    },
  };
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string) => {
      const body = url.endsWith("/api/state")
        ? state
        : url.endsWith("/api/audit")
          ? { chain_valid: true, count: 0, events: [] }
          : { reachable: false, url: "", model: "", keep_alive: "2m", ram_when_loaded_mb: 0 };
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
    })
  );

  render(<App />);
  await waitFor(() => {
    expect(screen.getByText(/Saúde dos discos não medida/)).toBeTruthy();
  });
  expect(screen.queryByText(/UNKNOWN/)).toBeNull();
});
