export declare const BOT_FIGHT_GUIDANCE: string;
export declare function parseDeployArgs(argv: string[]): { domain: string | undefined; secretsFile: string | undefined; help: boolean };
export declare function validateCustomDomain(input: unknown): string;
export declare function issuerFromDeployOutput(output: string, domain?: string): string | undefined;
export declare function parseSecretsFile(text: string, name?: string): Record<string, string>;
export declare function deploySecrets(userSecrets: Record<string, string> | undefined, domain?: string): Record<string, string>;
export declare function cleanupOnSignal(
  cleanup: () => void,
  proc?: { once(signal: "SIGINT" | "SIGTERM", listener: () => void): unknown; exit(code: number): unknown },
): void;
export declare function wranglerDeployArgs(input: { domain?: string; secretsPath?: string }): string[];
export declare function classifyMcpProbe(probe: {
  status: number;
  headers: { get(name: string): string | null } | Record<string, string>;
  body: string;
}): { kind: "ok" | "bot_fight_mode" | "challenge" } | { kind: "unexpected"; status: number };
export declare function botFightGuidance(host: string): string;
