import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import {
  createAgentClient,
  AgentVerificationError,
  evaluateTxPolicy,
  parseDrops,
  dropsToXrp,
} from "../src/index.mjs";

const ALICE = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
const BOB = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
const CAROL = "rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH";
const HASH_A = "A".repeat(64);
const HASH_B = "B".repeat(64);
const LEDGER_HASH = "C".repeat(64);
const ROOT_HASH = "D".repeat(64);
const KEY_HASH = "E".repeat(64);
const VALID_BLOB = "120000228000000024000000016140000000000F424068400000000000000C";

function startMockServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const rawBody = Buffer.concat(chunks).toString("utf8");
      let body = null;
      try {
        body = rawBody ? JSON.parse(rawBody) : null;
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "invalid_json" }));
        return;
      }

      try {
        const out = await handler(req, body);
        const status = out?.status ?? 200;
        const payload = out?.body ?? out;
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(payload));
      } catch (err) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        server,
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

describe("@challenger-xrpl/agent", () => {
  let mockRpc;
  let mockRpc2;
  let mockMcp;
  let rpcBehavior;
  let rpc2Behavior;
  let mcpBehavior;
  let simulateCalls = 0;

  before(async () => {
    mockRpc = await startMockServer((_req, body) => {
      if (body?.method === "simulate") simulateCalls++;
      return rpcBehavior(body);
    });
    mockRpc2 = await startMockServer((_req, body) => rpc2Behavior(body));
    mockMcp = await startMockServer((_req, body) => mcpBehavior(body));
  });

  after(async () => {
    await Promise.all([mockRpc.close(), mockRpc2.close(), mockMcp.close()]);
  });

  describe("utility helpers", () => {
    it("parses drops safely into BigInt and formats XRP", () => {
      assert.equal(parseDrops("1500000"), 1_500_000n);
      assert.equal(parseDrops(42), 42n);
      assert.equal(parseDrops(100_000_000_000_000_000n), 100_000_000_000_000_000n);
      assert.equal(dropsToXrp(1_500_000n), "1.5");
      assert.equal(dropsToXrp(1_000_000n), "1");
      assert.equal(dropsToXrp(12n), "0.000012");
      assert.throws(() => parseDrops("-1"), AgentVerificationError);
      assert.throws(() => parseDrops("1.5"), AgentVerificationError);
      assert.throws(() => parseDrops(" 100 "), AgentVerificationError);
    });
  });

  describe("verifyAccount", () => {
    it("accepts a validated account with Challenger local quorum proof", async () => {
      rpcBehavior = (body) => {
        assert.equal(body.method, "account_info");
        assert.equal(body.params[0].ledger_index, "validated");
        assert.equal(body.params[0].proof, true);
        return {
          result: {
            status: "success",
            validated: true,
            ledger_index: 95_000_123,
            ledger_hash: LEDGER_HASH,
            account_data: {
              Account: ALICE,
              Balance: "25000000",
              Sequence: 42,
              OwnerCount: 3,
              Flags: 0,
            },
            challenger_proof: {
              verified_locally: true,
              quorum_validated: true,
              root_hash: ROOT_HASH,
              ledger_hash: LEDGER_HASH,
            },
          },
        };
      };

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      const res = await agent.verifyAccount(ALICE);
      assert.equal(res.verified, true);
      assert.equal(res.account, ALICE);
      assert.equal(res.balanceDrops, 25_000_000n);
      assert.equal(res.balanceXrp, "25");
      assert.equal(res.sequence, 42);
      assert.equal(res.ledgerIndex, 95_000_123);
      assert.equal(res.ledgerHash, LEDGER_HASH);
      assert.equal(res.proof.mode, "local_quorum");
      assert.equal(res.proof.rootHash, ROOT_HASH);
    });

    it("accepts a validated account with explicit SHAMap Merkle proof nodes", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: true,
          ledger_index: 95_000_124,
          ledger_hash: LEDGER_HASH,
          account_data: {
            Account: ALICE,
            Balance: "10000000",
            Sequence: 7,
          },
          shamap_proof: {
            root_hash: ROOT_HASH,
            key: KEY_HASH,
            nodes: ["aa11bb22", "cc33dd44"],
            quorum_validated: true,
          },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      const res = await agent.verifyAccount(ALICE);
      assert.equal(res.verified, true);
      assert.equal(res.proof.mode, "shamap_proof");
      assert.equal(res.proof.nodeCount, 2);
    });

    it("rejects unvalidated account state (fail-closed)", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: false,
          ledger_current_index: 95_000_125,
          account_data: { Account: ALICE, Balance: "10000000", Sequence: 7 },
          challenger_proof: { verified_locally: true, quorum_validated: true },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      await assert.rejects(
        () => agent.verifyAccount(ALICE),
        (err) => err instanceof AgentVerificationError && err.code === "UNVALIDATED_STATE"
      );
    });

    it("rejects account response missing SHAMap/Challenger proof", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: true,
          ledger_index: 95_000_126,
          account_data: { Account: ALICE, Balance: "10000000", Sequence: 7 },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      await assert.rejects(
        () => agent.verifyAccount(ALICE),
        (err) => err instanceof AgentVerificationError && err.code === "MISSING_PROOF"
      );
    });

    it("rejects tampered or unverified proof", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: true,
          ledger_index: 95_000_127,
          account_data: { Account: ALICE, Balance: "10000000", Sequence: 7 },
          challenger_proof: { verified_locally: false, quorum_validated: true },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      await assert.rejects(
        () => agent.verifyAccount(ALICE),
        (err) => err instanceof AgentVerificationError && err.code === "INVALID_PROOF"
      );
    });

    it("rejects account mismatch in returned account_data", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: true,
          ledger_index: 95_000_128,
          account_data: { Account: BOB, Balance: "10000000", Sequence: 7 },
          challenger_proof: { verified_locally: true, quorum_validated: true },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      await assert.rejects(
        () => agent.verifyAccount(ALICE),
        (err) => err instanceof AgentVerificationError && err.code === "ACCOUNT_MISMATCH"
      );
    });
  });

  describe("verifyPaymentFinality", () => {
    it("verifies a valid finalized payment with exact destination and delivered_amount >= minDrops", async () => {
      rpcBehavior = (body) => {
        assert.equal(body.method, "tx");
        assert.equal(body.params[0].transaction, HASH_A);
        return {
          result: {
            status: "success",
            validated: true,
            hash: HASH_A,
            ledger_index: 95_000_200,
            ledger_hash: LEDGER_HASH,
            TransactionType: "Payment",
            Account: ALICE,
            Destination: BOB,
            DestinationTag: 1234,
            Amount: "5000000",
            Fee: "12",
            meta: {
              TransactionResult: "tesSUCCESS",
              delivered_amount: "5000000",
            },
            challenger_proof: {
              verified_locally: true,
              quorum_validated: true,
              root_hash: ROOT_HASH,
            },
          },
        };
      };

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      const res = await agent.verifyPaymentFinality(HASH_A, {
        expectedDestination: BOB,
        minDrops: 5_000_000n,
        expectedDestinationTag: 1234,
      });

      assert.equal(res.verified, true);
      assert.equal(res.engineResult, "tesSUCCESS");
      assert.equal(res.destination, BOB);
      assert.equal(res.deliveredDrops, 5_000_000n);
      assert.equal(res.deliveredXrp, "5");
      assert.equal(res.feeDrops, 12n);
      assert.equal(res.proof.verified, true);
    });

    it("rejects wrong destination", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: true,
          hash: HASH_A,
          ledger_index: 95_000_201,
          TransactionType: "Payment",
          Account: ALICE,
          Destination: CAROL,
          Amount: "5000000",
          meta: { TransactionResult: "tesSUCCESS", delivered_amount: "5000000" },
          challenger_proof: { verified_locally: true, quorum_validated: true, root_hash: ROOT_HASH },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      await assert.rejects(
        () => agent.verifyPaymentFinality(HASH_A, { expectedDestination: BOB, minDrops: 1_000_000n }),
        (err) => err instanceof AgentVerificationError && err.code === "DESTINATION_MISMATCH"
      );
    });

    it("rejects underpaid payment and blocks partial-payment spoofing via delivered_amount", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: true,
          hash: HASH_A,
          ledger_index: 95_000_202,
          TransactionType: "Payment",
          Account: ALICE,
          Destination: BOB,
          Flags: 0x00020000, // tfPartialPayment
          Amount: "10000000", // Spoofed max amount
          meta: { TransactionResult: "tesSUCCESS", delivered_amount: "500" }, // Actual delivered drops!
          challenger_proof: { verified_locally: true, quorum_validated: true, root_hash: ROOT_HASH },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      await assert.rejects(
        () => agent.verifyPaymentFinality(HASH_A, { expectedDestination: BOB, minDrops: 1_000_000n }),
        (err) => err instanceof AgentVerificationError && err.code === "UNDERPAID"
      );
    });

    it("rejects unvalidated transaction", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: false,
          hash: HASH_A,
          TransactionType: "Payment",
          Account: ALICE,
          Destination: BOB,
          Amount: "5000000",
          meta: { TransactionResult: "tesSUCCESS", delivered_amount: "5000000" },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      await assert.rejects(
        () => agent.verifyPaymentFinality(HASH_A, { expectedDestination: BOB, minDrops: 1_000_000n }),
        (err) => err instanceof AgentVerificationError && err.code === "UNVALIDATED_TX"
      );
    });

    it("rejects non-tesSUCCESS transaction (e.g. tecPATH_DRY)", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: true,
          hash: HASH_A,
          ledger_index: 95_000_203,
          TransactionType: "Payment",
          Account: ALICE,
          Destination: BOB,
          Amount: "5000000",
          meta: { TransactionResult: "tecPATH_DRY" },
          challenger_proof: { verified_locally: true, quorum_validated: true, root_hash: ROOT_HASH },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      await assert.rejects(
        () => agent.verifyPaymentFinality(HASH_A, { expectedDestination: BOB, minDrops: 1_000_000n }),
        (err) => err instanceof AgentVerificationError && err.code === "TX_NOT_SUCCESS"
      );
    });

    it("rejects finalized payment missing proof when client requireProof defaults to true", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: true,
          hash: HASH_A,
          ledger_index: 95_000_204,
          TransactionType: "Payment",
          Account: ALICE,
          Destination: BOB,
          Amount: "5000000",
          meta: { TransactionResult: "tesSUCCESS", delivered_amount: "5000000" },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      await assert.rejects(
        () => agent.verifyPaymentFinality(HASH_A, { expectedDestination: BOB, minDrops: 1_000_000n }),
        (err) => err instanceof AgentVerificationError && err.code === "MISSING_PROOF"
      );
    });

    it("rejects finalized payment when returned tx hash is omitted", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: true,
          ledger_index: 95_000_205,
          TransactionType: "Payment",
          Account: ALICE,
          Destination: BOB,
          Amount: "5000000",
          meta: { TransactionResult: "tesSUCCESS", delivered_amount: "5000000" },
          challenger_proof: { verified_locally: true, quorum_validated: true, root_hash: ROOT_HASH },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      await assert.rejects(
        () => agent.verifyPaymentFinality(HASH_A, { expectedDestination: BOB, minDrops: 1_000_000n }),
        (err) => err instanceof AgentVerificationError && err.code === "TX_HASH_MISMATCH"
      );
    });

    it("rejects raw shamap_proof omitting quorum_validated when requireQuorum is true", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          validated: true,
          hash: HASH_A,
          ledger_index: 95_000_206,
          TransactionType: "Payment",
          Account: ALICE,
          Destination: BOB,
          Amount: "5000000",
          meta: { TransactionResult: "tesSUCCESS", delivered_amount: "5000000" },
          shamap_proof: {
            root_hash: ROOT_HASH,
            key: KEY_HASH,
            nodes: ["aa11bb22"],
          },
        },
      });

      const agent = createAgentClient({ meshUrl: mockRpc.url });
      await assert.rejects(
        () => agent.verifyPaymentFinality(HASH_A, { expectedDestination: BOB, minDrops: 1_000_000n }),
        (err) => err instanceof AgentVerificationError && err.code === "UNVALIDATED_QUORUM"
      );
    });
  });

  describe("simulateAndCheckPolicy", () => {
    it("returns ALLOW when local policy passes and RPC simulate returns tesSUCCESS", async () => {
      rpcBehavior = (body) => {
        assert.equal(body.method, "simulate");
        return {
          result: {
            status: "success",
            engine_result: "tesSUCCESS",
            meta: { TransactionResult: "tesSUCCESS" },
            tx_json: body.params[0].tx_json,
          },
        };
      };

      const agent = createAgentClient({
        meshUrl: mockRpc.url,
        policy: {
          maxSpendDrops: 5_000_000n,
          maxFeeDrops: 50_000n,
          allowedDestinations: [BOB],
        },
      });

      const out = await agent.simulateAndCheckPolicy({
        TransactionType: "Payment",
        Account: ALICE,
        Destination: BOB,
        Amount: "2000000",
        Fee: "12",
      });

      assert.equal(out.safeToSign, true);
      assert.equal(out.verdict, "ALLOW");
      assert.deepEqual(out.reasons, []);
      assert.equal(out.simulation.engineResult, "tesSUCCESS");
      assert.equal(out.simulation.applied, true);
    });

    it("uses MCP xrpl_simulate_tx when mcpUrl is configured", async () => {
      mcpBehavior = (body) => {
        assert.equal(body.method, "tools/call");
        assert.equal(body.params.name, "xrpl_simulate_tx");
        return {
          jsonrpc: "2.0",
          id: body.id,
          result: {
            isError: false,
            structuredContent: {
              engine_result: "tesSUCCESS",
              fee_drops: "12",
            },
          },
        };
      };

      const agent = createAgentClient({
        mcpUrl: mockMcp.url,
        policy: { maxSpendDrops: 1_000_000n, allowedDestinations: [BOB] },
      });

      const out = await agent.simulateAndCheckPolicy({
        TransactionType: "Payment",
        Account: ALICE,
        Destination: BOB,
        Amount: "500000",
        Fee: "12",
      });

      assert.equal(out.safeToSign, true);
      assert.equal(out.verdict, "ALLOW");
      assert.equal(out.simulation.engineResult, "tesSUCCESS");
    });

    it("fails closed on spend limit, fee limit, allowlist, and partial payment BEFORE hitting RPC", async () => {
      const beforeCalls = simulateCalls;
      const agent = createAgentClient({
        meshUrl: mockRpc.url,
        policy: {
          maxSpendDrops: 1_000_000n,
          maxFeeDrops: 1_000n,
          allowedDestinations: [BOB],
        },
      });

      // Exceeds spend
      const overSpend = await agent.simulateAndCheckPolicy({
        TransactionType: "Payment",
        Account: ALICE,
        Destination: BOB,
        Amount: "1000001",
        Fee: "12",
      });
      assert.equal(overSpend.safeToSign, false);
      assert.equal(overSpend.verdict, "DENY");
      assert.equal(overSpend.simulation, null);

      // Exceeds fee
      const overFee = await agent.simulateAndCheckPolicy({
        TransactionType: "Payment",
        Account: ALICE,
        Destination: BOB,
        Amount: "1000",
        Fee: "5000",
      });
      assert.equal(overFee.safeToSign, false);
      assert.equal(overFee.verdict, "DENY");

      // Destination not allowlisted
      const badDest = await agent.simulateAndCheckPolicy({
        TransactionType: "Payment",
        Account: ALICE,
        Destination: CAROL,
        Amount: "1000",
        Fee: "12",
      });
      assert.equal(badDest.safeToSign, false);
      assert.equal(badDest.verdict, "DENY");

      // Partial payment flag denied by default
      const partial = evaluateTxPolicy(
        {
          TransactionType: "Payment",
          Account: ALICE,
          Destination: BOB,
          Amount: "1000",
          Fee: "12",
          Flags: 0x00020000,
        },
        { maxSpendDrops: 1_000_000n }
      );
      assert.equal(partial.allowed, false);

      // Missing maxSpendDrops fails closed
      const missingMax = evaluateTxPolicy({
        TransactionType: "Payment",
        Account: ALICE,
        Destination: BOB,
        Amount: "1000",
        Fee: "12",
      });
      assert.equal(missingMax.allowed, false);

      assert.equal(simulateCalls, beforeCalls, "policy violations must short-circuit before network simulate");
    });

    it("fails closed when simulation returns non-tesSUCCESS or HTTP 500", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          engine_result: "tecUNFUNDED_PAYMENT",
          meta: { TransactionResult: "tecUNFUNDED_PAYMENT" },
        },
      });

      const agent = createAgentClient({
        meshUrl: mockRpc.url,
        policy: { maxSpendDrops: 5_000_000n },
      });

      const unfunded = await agent.simulateAndCheckPolicy({
        TransactionType: "Payment",
        Account: ALICE,
        Destination: BOB,
        Amount: "1000",
        Fee: "12",
      });
      assert.equal(unfunded.safeToSign, false);
      assert.equal(unfunded.verdict, "DENY");
      assert.equal(unfunded.simulation.engineResult, "tecUNFUNDED_PAYMENT");

      rpcBehavior = () => ({ status: 500, body: { error: "internal" } });
      const errOut = await agent.simulateAndCheckPolicy({
        TransactionType: "Payment",
        Account: ALICE,
        Destination: BOB,
        Amount: "1000",
        Fee: "12",
      });
      assert.equal(errOut.safeToSign, false);
      assert.equal(errOut.verdict, "DENY");
    });

    it("enforces fee limit on simulation.result.tx_json.Fee and simulation.normalized_tx.Fee", async () => {
      const agent = createAgentClient({
        meshUrl: mockRpc.url,
        policy: { maxSpendDrops: 5_000_000n, maxFeeDrops: 100n },
      });

      rpcBehavior = () => ({
        result: {
          status: "success",
          engine_result: "tesSUCCESS",
          result: { tx_json: { Fee: "500" } },
        },
      });
      const res1 = await agent.simulateAndCheckPolicy({
        TransactionType: "Payment",
        Account: ALICE,
        Destination: BOB,
        Amount: "1000",
      });
      assert.equal(res1.safeToSign, false);
      assert.equal(res1.verdict, "DENY");

      rpcBehavior = () => ({
        result: {
          status: "success",
          engine_result: "tesSUCCESS",
          normalized_tx: { Fee: "500" },
        },
      });
      const res2 = await agent.simulateAndCheckPolicy({
        TransactionType: "Payment",
        Account: ALICE,
        Destination: BOB,
        Amount: "1000",
      });
      assert.equal(res2.safeToSign, false);
      assert.equal(res2.verdict, "DENY");
    });

    it("enforces strict default allowedTxTypes, IOU/MPT SendMax, spend across tx types, PaymentChannelFund destination, Iterable sets, and BigInt amounts", () => {
      // Default allowedTxTypes denies dangerous account takeover tx types
      const takeover = evaluateTxPolicy({
        TransactionType: "SetRegularKey",
        Account: ALICE,
        RegularKey: CAROL,
        Fee: "12",
      });
      assert.equal(takeover.allowed, false);

      // Cross-currency Payment with XRP string Amount and IOU object SendMax denied when allowIouPayments is unset
      const crossCcy = evaluateTxPolicy(
        {
          TransactionType: "Payment",
          Account: ALICE,
          Destination: BOB,
          Amount: "1",
          SendMax: { currency: "USD", issuer: CAROL, value: "1000" },
          Fee: "12",
        },
        { maxSpendDrops: 1_000_000n }
      );
      assert.equal(crossCcy.allowed, false);

      // CheckCreate, OfferCreate, NFTokenCreateOffer, AMMDeposit exceeding maxSpendDrops are denied
      const overCheck = evaluateTxPolicy(
        { TransactionType: "CheckCreate", Account: ALICE, Destination: BOB, SendMax: "2000000", Fee: "12" },
        { allowedTxTypes: ["CheckCreate"], maxSpendDrops: 1_000_000n }
      );
      assert.equal(overCheck.allowed, false);

      const overOffer = evaluateTxPolicy(
        {
          TransactionType: "OfferCreate",
          Account: ALICE,
          TakerGets: "2000000",
          TakerPays: { currency: "USD", issuer: CAROL, value: "1" },
          Fee: "12",
        },
        { maxSpendDrops: 1_000_000n }
      );
      assert.equal(overOffer.allowed, false);

      const overNft = evaluateTxPolicy(
        { TransactionType: "NFTokenCreateOffer", Account: ALICE, Amount: "2000000", Fee: "12" },
        { allowedTxTypes: ["NFTokenCreateOffer"], maxSpendDrops: 1_000_000n }
      );
      assert.equal(overNft.allowed, false);

      const overAmm = evaluateTxPolicy(
        { TransactionType: "AMMDeposit", Account: ALICE, Amount: "2000000", Fee: "12" },
        { allowedTxTypes: ["AMMDeposit"], maxSpendDrops: 1_000_000n }
      );
      assert.equal(overAmm.allowed, false);

      // PaymentChannelFund denied when allowedDestinations is set
      const chFund = evaluateTxPolicy(
        { TransactionType: "PaymentChannelFund", Account: ALICE, Channel: HASH_A, Amount: "1000", Fee: "12" },
        { maxSpendDrops: 1_000_000n, allowedDestinations: [BOB] }
      );
      assert.equal(chFund.allowed, false);

      // Payment with bigint Amount and DeliverMax evaluates cleanly without throwing TypeError
      const bigintMatch = evaluateTxPolicy(
        {
          TransactionType: "Payment",
          Account: ALICE,
          Destination: BOB,
          Amount: 500n,
          DeliverMax: 500n,
          Fee: 12n,
        },
        { maxSpendDrops: 1_000_000n }
      );
      assert.equal(bigintMatch.allowed, true);

      const bigintMismatch = evaluateTxPolicy(
        {
          TransactionType: "Payment",
          Account: ALICE,
          Destination: BOB,
          Amount: 500n,
          DeliverMax: 600n,
          Fee: 12n,
        },
        { maxSpendDrops: 1_000_000n }
      );
      assert.equal(bigintMismatch.allowed, false);

      // Single-use generator/iterator must fail closed on BOTH first and second calls (no exhaustion bypass)
      function* blockedGen() {
        yield CAROL;
      }
      const genPolicy = { maxSpendDrops: 1_000_000n, blockedDestinations: blockedGen() };
      const txToCarol = { TransactionType: "Payment", Account: ALICE, Destination: CAROL, Amount: "1000", Fee: "12" };
      assert.equal(evaluateTxPolicy(txToCarol, genPolicy).allowed, false);
      assert.equal(evaluateTxPolicy(txToCarol, genPolicy).allowed, false);

      // Reusable Set / Array policy sets consistently DENY across repeated calls
      const setPolicy = { maxSpendDrops: 1_000_000n, blockedDestinations: new Set([CAROL]) };
      assert.equal(evaluateTxPolicy(txToCarol, setPolicy).allowed, false);
      assert.equal(evaluateTxPolicy(txToCarol, setPolicy).allowed, false);

      const bareStrDenied = evaluateTxPolicy(
        { TransactionType: "Payment", Account: ALICE, Destination: BOB, Amount: "1000", Fee: "12" },
        { maxSpendDrops: 1_000_000n, allowedDestinations: BOB }
      );
      assert.equal(bareStrDenied.allowed, false);
    });
  });

  describe("broadcastMesh", () => {
    it("fans out across multiple mesh relays and survives single-relay censorship/failure", async () => {
      rpcBehavior = () => ({ status: 503, body: { error: "censored_or_down" } });
      rpc2Behavior = (body) => {
        assert.equal(body.method, "submit");
        assert.equal(body.params[0].tx_blob, VALID_BLOB);
        return {
          result: {
            status: "success",
            engine_result: "tesSUCCESS",
            engine_result_code: 0,
            engine_result_message: "The transaction was applied.",
            accepted: true,
            tx_json: { hash: HASH_B },
          },
        };
      };

      const agent = createAgentClient({
        meshUrl: mockRpc.url,
        meshUrls: [mockRpc2.url],
      });

      const res = await agent.broadcastMesh(VALID_BLOB);
      assert.equal(res.txHash, HASH_B);
      assert.equal(res.engineResult, "tesSUCCESS");
      assert.equal(res.accepted, true);
      assert.equal(res.fanout.attempted, 2);
      assert.equal(res.fanout.succeeded, 1);
      assert.equal(res.fanout.failed, 1);
    });

    it("prefers tesSUCCESS over terQUEUED across fan-out responses", async () => {
      rpcBehavior = () => ({
        result: {
          status: "success",
          engine_result: "terQUEUED",
          tx_json: { hash: HASH_B },
        },
      });
      rpc2Behavior = () => ({
        result: {
          status: "success",
          engine_result: "tesSUCCESS",
          tx_json: { hash: HASH_B },
        },
      });

      const agent = createAgentClient({
        meshUrl: mockRpc.url,
        meshUrls: [mockRpc2.url],
      });

      const res = await agent.broadcastMesh(VALID_BLOB);
      assert.equal(res.engineResult, "tesSUCCESS");
      assert.equal(res.fanout.succeeded, 2);
    });

    it("throws BROADCAST_FAILED if all mesh relays fail and INVALID_TX_BLOB on bad hex", async () => {
      rpcBehavior = () => ({ status: 502, body: { error: "bad_gateway" } });
      const agent = createAgentClient({ meshUrl: mockRpc.url });

      await assert.rejects(
        () => agent.broadcastMesh(VALID_BLOB),
        (err) => err instanceof AgentVerificationError && err.code === "BROADCAST_FAILED"
      );

      await assert.rejects(
        () => agent.broadcastMesh("not-valid-hex!"),
        (err) => err instanceof AgentVerificationError && err.code === "INVALID_TX_BLOB"
      );
    });
  });
});
