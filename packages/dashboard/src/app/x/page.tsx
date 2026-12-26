import { redirect } from "next/navigation";
import { encodeXray } from "@promptsonar/core";

// An example card: a coding agent with 50 skills.
export default function Page() {
  redirect(`/x/${encodeXray({ skills: 50, canRun: 25, online: 6, keys: 10, words: 229_751, codeLines: 79_291, mcpServers: 0 })}`);
}
