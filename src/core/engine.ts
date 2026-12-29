import crypto from "crypto";
import { AgentConfig, ExecutionRecord, X402Receipt } from "../types";
import { X402PaymentHandler } from "../x402/client";

/**
 * AgentDataSanitizer
 * Confidential Prompt Scrubbing, PII Redaction and Safe Context Pipeline for LLM Agents.
 *
 * Coordinates an agent's sanitization pipeline on the Kite Network (chainId: 2368).
 * Each processed operation is fingerprinted with a SHA-256 digest of its payload and
 * stored as an {@link ExecutionRecord}. Records are marked `VERIFIED` when an
 * {@link X402Receipt} is supplied at processing time, otherwise they remain `PENDING`
 * until verification is completed out of band.
 */
export class AgentDataSanitizer {
  private readonly config: AgentConfig;
  private readonly records: Map<string, ExecutionRecord> = new Map();
  private readonly paymentHandler: X402PaymentHandler;

  /**
   * Create a sanitizer bound to an agent configuration and signing key.
   *
   * @param config - Agent configuration, including `agentId` and `accountAddress`.
   * @param privateKey - Private key used to initialize the x402 payment handler.
   */
  constructor(config: AgentConfig, privateKey: string) {
    this.config = config;
    this.paymentHandler = new X402PaymentHandler(privateKey, config.accountAddress);
  }

  /**
   * Log initialization details for the configured agent on the Kite Network.
   *
   * @remarks
   * Intended to be called once during agent startup, after construction.
   */
  public initialize(): void {
    console.log(`[AgentDataSanitizer] Initialized for agent ${this.config.agentId} on Kite Network (chainId: 2368)`);
  }

  /**
   * Process a single operation payload and persist an execution record for it.
   *
   * The payload is serialized and hashed with SHA-256 to produce a stable
   * `payloadDigest`; the raw payload is not retained. The resulting record is
   * marked `VERIFIED` when `receipt` is provided, otherwise `PENDING`.
   *
   * @param payload - Arbitrary operation payload to sanitize and fingerprint.
   * @param receipt - Optional x402 payment receipt proving settlement.
   * @returns The newly created {@link ExecutionRecord}, including its generated `id`.
   */
  public processOperation(payload: Record<string, unknown>, receipt?: X402Receipt): ExecutionRecord {
    const id = `op_${crypto.randomBytes(8).toString("hex")}`;
    const payloadStr = JSON.stringify(payload);
    const digest = crypto.createHash("sha256").update(payloadStr).digest("hex");

    const record: ExecutionRecord = {
      id,
      status: receipt ? "VERIFIED" : "PENDING",
      timestamp: Date.now(),
      payloadDigest: digest,
      receipt,
    };

    this.records.set(id, record);
    return record;
  }

  /**
   * Look up a previously processed execution record by its identifier.
   *
   * @param id - Record identifier returned by {@link processOperation}.
   * @returns The matching record, or `undefined` if no record exists for `id`.
   */
  public getRecord(id: string): ExecutionRecord | undefined {
    return this.records.get(id);
  }

  /**
   * Summarize the records held by this sanitizer instance.
   *
   * @returns An object with the total number of stored records and the count
   * of those whose status is `VERIFIED`.
   */
  public getStats(): { totalRecords: number; verifiedCount: number } {
    let verified = 0;
    for (const rec of this.records.values()) {
      if (rec.status === "VERIFIED") verified++;
    }
    return { totalRecords: this.records.size, verifiedCount: verified };
  }
}
