export interface KlarionClientOptions {
  /** Bare origin URL enrolled in Klarion Guard Cloud (e.g. "https://api.acme.com"). */
  site: string;
  /** Per-site HMAC edge secret generated in Klarion Guard Cloud. */
  secret: string;
  /** Klarion Guard Cloud gateway origin (defaults to "https://klarion.sh"). */
  endpoint?: string;
  /** Gateway timeout in milliseconds before failing open/closed (default: 150). */
  timeoutMs?: number;
  /** If true, block requests when the gateway is unreachable (default: false = fail-open). */
  failClosed?: boolean;
  /** Require and verify `x-guard-response-mac: v1=...` on every response (default: true). */
  requireResponseMac?: boolean;
  /** Trust X-Forwarded-For / CF-Connecting-IP / X-Real-IP headers (default: false; enable only behind a trusted proxy). */
  trustProxyHeaders?: boolean;
  /** Optional custom fetch implementation. */
  fetchImpl?: typeof fetch;
}

export interface DecisionInput {
  ip?: string;
  path: string;
  method?: string;
  identity?: string;
  session?: string;
  verifiedAt?: number;
  canaryToken?: string;
  probeSample?: string;
  userAgent?: string;
  missingBrowserHeaders?: boolean;
  ja4h?: string;
  secChUa?: string;
  browserSignals?: string[];
}

export interface KlarionDecision {
  action: 'allow' | 'throttle' | 'block' | 'decoy';
  reason: string;
  route: string;
  would?: string;
  wait?: number;
  payload?: unknown;
  risk?: { score: number; signals: string[] };
  receipt?: {
    eventId: number;
    policyRevision: number;
    mode: string;
    proof: Record<string, unknown>;
  };
  failOpen?: boolean;
  error?: string;
}

export interface KlarionClient {
  evaluate(input: DecisionInput): Promise<KlarionDecision>;
  evaluateFetchRequest(request: Request, extra?: Partial<DecisionInput>): Promise<KlarionDecision>;
}

export function truncateUtf8Bytes(str: string, maxBytes: number): string;

export function extractBodyProbeWindow(rawText: string): string;

export function extractClientIp(
  getHeader: (name: string) => string | undefined | null,
  fallbackIp?: string,
  trustProxyHeaders?: boolean
): string;

export function computeJa4h(
  method: string,
  headerEntries: Iterable<[string, string]>
): Promise<string>;

export function createKlarionClient(options: KlarionClientOptions): KlarionClient;

export function decisionToResponse(decision: KlarionDecision | null | undefined): Response | null;

export function klarionExpress(
  options: KlarionClientOptions & {
    resolveContext?: (req: any) => Partial<DecisionInput> | Promise<Partial<DecisionInput>>;
  }
): (req: any, res: any, next: (err?: any) => void) => Promise<void>;

export function klarionNextMiddleware(
  options: KlarionClientOptions
): (request: Request, extra?: Partial<DecisionInput>) => Promise<Response | null>;

export function klarionWorker(options: KlarionClientOptions): {
  fetch(request: Request): Promise<Response>;
};
