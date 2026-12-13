// Provision + serve the owned vulnerable lab as a registered research program
// so the interactive subscription flow (devox chat) can target it:
//   1) starts the lab on a fixed loopback port (stays running),
//   2) writes research-programs.json + research-secrets.json into the claude profile,
//   3) you then run `devox chat`, ask for bugs, and approve the propose_research scope.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { startLab } from "../src/lab";

const PROFILE = process.env.DEVOX_PROFILE || "claude";
const PORT = Number(process.env.LAB_PORT || 7777);
const PROGRAM_ID = "owned-lab";
const profileDir = join(process.cwd(), ".state/harness/interactive/profiles", PROFILE);

const lab = startLab("vulnerable", PORT);
const origin = lab.server.url.origin;

mkdirSync(profileDir, { recursive: true });

writeFileSync(join(profileDir, "research-programs.json"), JSON.stringify({
  schemaVersion: 1,
  programs: [{
    id: PROGRAM_ID,
    label: "Owned vulnerable lab (loopback)",
    config: lab.config,
    profiles: ["baseline", "rag", "skill-rag"],
  }],
}, null, 2));

writeFileSync(join(profileDir, "research-secrets.json"), JSON.stringify({
  schemaVersion: 1,
  programs: [{
    programId: PROGRAM_ID,
    origins: [origin],
    values: lab.secrets,
  }],
}, null, 2));

console.log(JSON.stringify({
  status: "serving",
  program: PROGRAM_ID,
  target: origin,
  profile: PROFILE,
  wrote: ["research-programs.json", "research-secrets.json"],
  next: [
    "In another terminal: devox chat",
    `Then type: owned-lab programinda yetki aciklarini ara, propose_research ile scope oner`,
    "Approve the scope when prompted. Leave THIS process running.",
  ],
}, null, 2));

process.on("SIGINT", () => { lab.stop(); process.exit(0); });
await new Promise(() => {}); // keep the lab alive
