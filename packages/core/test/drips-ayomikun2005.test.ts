import { readFileSync } from "node:fs";

import { Keypair, StrKey, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it, vi } from "vitest";

import { analyze, decodeEnvelope } from "../src/index.ts";
import { accountRef } from "../src/decode/account.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);
const PUBLIC = "Public Global Stellar Network ; September 2015";

function load(name: string): { xdr: string; network_passphrase: string; expected?: Record<string, unknown> } {
  return JSON.parse(readFileSync(new URL(name, FIXTURES), "utf8")) as {
    xdr: string;
    network_passphrase: string;
    expected?: Record<string, unknown>;
  };
}

describe("drips: Ayomikun2005", () => {
  it("#175 decodes an InvokeHostFunction uploading raw WASM bytecode", () => {
    const f = load("hostile/upload_wasm.json");
    const res = decodeEnvelope(f.xdr, f.network_passphrase);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.tx.operations[0]?.type).toBe("invokeHostFunction");
    expect(res.tx.txHash).toMatch(/^[0-9a-f]{64}$/);
    expect(res.tx.operations).toHaveLength(1);
  });

  it("#173 normalizes muxed IDs 0 and u64::MAX without precision loss", () => {
    const key = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(1));
    const expected = StrKey.encodeEd25519PublicKey(key.rawPublicKey());
    for (const id of [0n, 18446744073709551615n]) {
      const muxed = xdr.MuxedAccount.keyTypeMuxedEd25519(
        new xdr.MuxedAccountMed25519({ id, ed25519: key.rawPublicKey() }),
      );
      expect(accountRef(muxed)).toEqual({ account: expected, muxedId: id.toString() });
    }
  });

  it("#172 analyze uses explicit context and makes no hidden fetch call", () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(() => {
      throw new Error("hidden fetch");
    });
    try {
      const f = load("benign/memo_id.json");
      const result = analyze(f.xdr, { networkPassphrase: f.network_passphrase });
      expect(result.txHash).toMatch(/^[0-9a-f]{64}$/);
      expect(result.status).toBe("partial");
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("#167 rejects whitespace or invalid base64 consistently as unanalyzable", () => {
    const f = load("hostile/whitespace_base64.json");
    expect(decodeEnvelope(f.xdr, f.network_passphrase)).toEqual({
      ok: false,
      status: "unanalyzable",
      reason: "decode_failed",
    });
    expect(decodeEnvelope("AAAA!", PUBLIC)).toEqual({
      ok: false,
      status: "unanalyzable",
      reason: "decode_failed",
    });
  });
});
