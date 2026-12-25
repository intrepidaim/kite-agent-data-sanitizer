import crypto from "crypto";
import { X402PaymentRequirement, X402Receipt } from "../types";

export class X402PaymentHandler {
  private readonly privateKey: string;
  public readonly accountAddress: string;

  constructor(privateKey: string, accountAddress: string) {
    this.privateKey = privateKey;
    this.accountAddress = accountAddress;
  }

  /**
   * Parse a `WWW-Authenticate` header from an HTTP 402 Payment Required response
   * into a structured x402 payment requirement.
   *
   * The header is expected to be a comma-separated list of `key=value` pairs,
   * for example: `x402 payee=0xabc, amount=1000, token=0xdef, nonce=n1, expiry=1700000000000`.
   * Values may be optionally wrapped in double quotes.
   *
   * Defaults applied when not present in the header:
   * - `scheme`: `"x402"`
   * - `chainId`: `2368`
   * - `network`: `"kite-testnet"`
   *
   * @param headerValue - Raw value of the `WWW-Authenticate` header.
   * @returns The parsed {@link X402PaymentRequirement}.
   * @throws {Error} If `headerValue` is empty or whitespace-only.
   */
  public parseChallenge(headerValue: string): X402PaymentRequirement {
    if (!headerValue || headerValue.trim().length === 0) {
      throw new Error("Cannot parse x402 challenge: empty WWW-Authenticate header");
    }

    const parts = headerValue.split(",").map((s) => s.trim());
    const result: Partial<X402PaymentRequirement> = {
      scheme: "x402",
      chainId: 2368,
      network: "kite-testnet",
    };

    for (const part of parts) {
      const [key, val] = part.split("=").map((v) => v.trim().replace(/^"|"$/g, ""));
      if (key === "payee") result.payee = val;
      if (key === "amount") result.amount = BigInt(val);
      if (key === "token") result.tokenAddress = val;
      if (key === "nonce") result.nonce = val;
      if (key === "expiry") result.expiry = parseInt(val, 10);
    }

    return result as X402PaymentRequirement;
  }

  /**
   * Generate a signed cryptographic receipt that satisfies an x402 payment
   * challenge.
   *
   * The receipt is signed with an HMAC-SHA256 digest over the receipt ID, payer
   * address, payee, amount, nonce, and issuance timestamp using the handler's
   * private key. The returned receipt can be transmitted to the payee for
   * verification via {@link verifyReceipt}.
   *
   * @param req - The payment requirement produced by {@link parseChallenge}.
   * @returns A signed {@link X402Receipt} bound to the current account address.
   */
  public generateReceipt(req: X402PaymentRequirement): X402Receipt {
    const receiptId = `rcpt_${crypto.randomBytes(12).toString("hex")}`;
    const timestamp = Date.now();
    const digestPayload = `${receiptId}:${this.accountAddress}:${req.payee}:${req.amount}:${req.nonce}:${timestamp}`;
    const signature = crypto.createHmac("sha256", this.privateKey).update(digestPayload).digest("hex");

    return {
      receiptId,
      payer: this.accountAddress,
      payee: req.payee,
      amount: req.amount,
      signature,
      timestamp,
    };
  }

  /**
   * Verify a receipt on the payee side against the original payment
   * requirement.
   *
   * A receipt is considered valid when the payee matches (case-insensitively),
   * the paid amount covers the required amount, the requirement has not expired,
   * and a non-empty signature is present.
   *
   * @param receipt - The receipt to validate.
   * @param req - The original payment requirement to validate against.
   * @returns `true` if the receipt satisfies the requirement, otherwise `false`.
   */
  public verifyReceipt(receipt: X402Receipt, req: X402PaymentRequirement): boolean {
    if (receipt.payee.toLowerCase() !== req.payee.toLowerCase()) return false;
    if (receipt.amount < req.amount) return false;
    if (Date.now() > req.expiry) return false;
    return Boolean(receipt.signature && receipt.signature.length > 0);
  }
}
