import { describeSuite } from "@moonwall/cli";
import type { KeyringPair } from "@moonwall/util";
import { MultiAddress, subtensor } from "@polkadot-api/descriptors";
import { ApiPromise, WsProvider } from "@polkadot/api";
import { Keyring } from "@polkadot/keyring";
import { hexToU8a, u8aToHex } from "@polkadot/util";
import { xxhashAsU8a } from "@polkadot/util-crypto";
import { sleep } from "@zombienet/utils";
import { Binary, type PolkadotClient, type TypedApi } from "polkadot-api";
import { afterAll, beforeAll, expect } from "vitest";
import {
    checkRuntime,
    encryptTransaction,
    getAccountNonce,
    getNextKey,
    getSignerFromKeypair,
    waitForFinalizedBlocks,
} from "../../utils";

const BURST_SIZE = 12;
const INSPECT_BLOCKS_AFTER_WRAPPER = 4;
const BLOCK_POLL_MS = 1_000;
const BLOCK_WAIT_TIMEOUT_MS = 120_000;
const NODE_WS_ENDPOINT = "ws://127.0.0.1:9947";
const BURST_SIGNER_BALANCE = 100_000_000_000n;

const SHIELD_OUTCOME_EVENTS = [
    "ExtrinsicStored",
    "ExtrinsicDispatched",
    "ExtrinsicDispatchFailed",
    "ExtrinsicDecodeFailed",
    "ExtrinsicExpired",
    "ExtrinsicPostponed",
    "ExtrinsicWeightExceeded",
];

const SHIELD_FAILURE_EVENTS = [
    "ExtrinsicDispatchFailed",
    "ExtrinsicDecodeFailed",
    "ExtrinsicExpired",
    "ExtrinsicWeightExceeded",
];

type BlockSnapshot = {
    hash: string;
    number: number;
    extrinsics: string[];
    events: Array<{ event: { section: string; method: string; data: unknown } }>;
    eventTexts: string[];
};

type BurstPlan = {
    signer: KeyringPair;
    signerName: string;
    wrapperNonce: number;
    expectedInnerNonce: number;
    signedWrapperHex: string;
    signedInnerHex: string;
    wrapperTxHash?: string;
    submitError?: string;
    wrapperBlock?: BlockSnapshot;
    wrapperExtrinsicIndex?: number;
};

const stringify = (value: unknown): string =>
    JSON.stringify(value, (_, v) => (typeof v === "bigint" ? v.toString() : v));

const hasEvent = (block: BlockSnapshot, eventName: string) =>
    block.eventTexts.some((event) => event.includes(eventName));

const getShieldEventId = (block: BlockSnapshot): string | undefined => {
    for (const record of block.events) {
        const { event } = record;
        if (event.section.toLowerCase() === "mevshield" && event.method === "EncryptedSubmitted") {
            const id = (event.data as { toArray?: () => unknown[] }).toArray?.()[0];
            return id ? id.toString() : undefined;
        }
    }
};

const waitForBestBlockAtLeast = async (api: TypedApi<typeof subtensor>, target: number) => {
    const deadline = Date.now() + BLOCK_WAIT_TIMEOUT_MS;
    while (Date.now() < deadline) {
        const current = await api.query.System.Number.getValue({ at: "best" });
        if (current >= target) return;
        await sleep(BLOCK_POLL_MS);
    }
    throw new Error(`Timed out waiting for best block >= #${target}`);
};

const getBlockSnapshot = async (
    polkadotJs: ApiPromise,
    client: PolkadotClient,
    blockNumber: number
): Promise<BlockSnapshot> => {
    const hash = (await client._request("chain_getBlockHash", [blockNumber])) as string;
    const block = (await client._request("chain_getBlock", [hash])) as { block: { extrinsics: string[] } };
    const eventRecords = (await polkadotJs.query.system.events.at(hash)) as unknown as Array<{
        event: { section: string; method: string; data: unknown };
    }>;
    const events = eventRecords.map((record) => ({
        event: {
            section: record.event.section,
            method: record.event.method,
            data: record.event.data,
        },
    }));

    return {
        hash,
        number: blockNumber,
        extrinsics: block.block.extrinsics.map((extrinsic) => extrinsic.toLowerCase()),
        events,
        eventTexts: events.map(({ event }) => `${event.section}.${event.method} ${event.data.toString()}`),
    };
};

describeSuite({
    id: "05_accepted_without_reveal",
    title: "MEV Shield — accepted wrapper must reveal or fail explicitly",
    foundationMethods: "zombie",
    testCases: ({ it, context, log }) => {
        let api: TypedApi<typeof subtensor>;
        let client: PolkadotClient;
        let polkadotJs: ApiPromise;
        let signers: Array<{ name: string; pair: KeyringPair }>;
        let recipient: KeyringPair;

        beforeAll(async () => {
            client = context.papi("Node");
            api = client.getTypedApi(subtensor);
            polkadotJs = await ApiPromise.create({ provider: new WsProvider(NODE_WS_ENDPOINT) });

            const keyring = new Keyring({ type: "sr25519" });
            const endowedSigners = [
                ["Alice", "//Alice"],
                ["Bob", "//Bob"],
                ["Charlie", "//Charlie"],
                ["Dave", "//Dave"],
                ["Eve", "//Eve"],
                ["Ferdie", "//Ferdie"],
            ].map(([name, uri]) => ({ name, pair: keyring.addFromUri(uri) }));
            const fundedBurstSigners = Array.from({ length: BURST_SIZE - endowedSigners.length }, (_, i) => ({
                name: `ShieldBurst${i + 1}`,
                pair: keyring.addFromUri(`//ShieldBurst${i + 1}`),
            }));
            signers = [...endowedSigners, ...fundedBurstSigners];
            recipient = keyring.addFromUri("//ShieldRecipient");

            await checkRuntime(api);
            await waitForFinalizedBlocks(api, 2);

            const alice = endowedSigners[0].pair;
            const aliceNonce = await getAccountNonce(api, alice.address);
            const fundingExtrinsics = await Promise.all(
                fundedBurstSigners.map(({ pair }, i) =>
                    api.tx.Balances.transfer_keep_alive({
                        dest: MultiAddress.Id(pair.address),
                        value: BURST_SIGNER_BALANCE,
                    }).sign(getSignerFromKeypair(alice), {
                        at: "best",
                        nonce: aliceNonce + i,
                        mortality: { mortal: true, period: 16 },
                    })
                )
            );
            await Promise.all(fundingExtrinsics.map((txHex) => client._request("author_submitExtrinsic", [txHex])));
            const fundingHead = await api.query.System.Number.getValue({ at: "best" });
            await waitForBestBlockAtLeast(api, fundingHead + 3);
        }, 120000);

        afterAll(async () => {
            await polkadotJs?.disconnect();
        });

        it({
            id: "T01",
            title: "Accepted concurrent wrappers either reveal or emit an explicit shield outcome",
            test: async () => {
                const startingBest = await api.query.System.Number.getValue({ at: "best" });
                await waitForBestBlockAtLeast(api, startingBest + 1);

                const submitHead = await api.query.System.Number.getValue({ at: "best" });
                const nextKey = await getNextKey(api);
                expect(nextKey).toBeDefined();
                if (!nextKey) throw new Error("Missing MevShield.NextKey at best head");

                const nextKeyHash = u8aToHex(xxhashAsU8a(nextKey, 128));
                const selectedSigners = signers.slice(0, BURST_SIZE);

                const plans: BurstPlan[] = [];
                for (const { name, pair } of selectedSigners) {
                    const wrapperNonce = await getAccountNonce(api, pair.address);
                    const expectedInnerNonce = wrapperNonce + 1;
                    const signedInnerHex = await api.tx.Balances.transfer_keep_alive({
                        dest: MultiAddress.Id(recipient.address),
                        value: 1_000_000_000n,
                    }).sign(getSignerFromKeypair(pair), {
                        at: "best",
                        nonce: expectedInnerNonce,
                        mortality: { mortal: false },
                    });
                    const ciphertext = await encryptTransaction(hexToU8a(signedInnerHex), nextKey);
                    const signedWrapperHex = await api.tx.MevShield.submit_encrypted({
                        ciphertext: Binary.fromBytes(ciphertext),
                    }).sign(getSignerFromKeypair(pair), {
                        at: "best",
                        nonce: wrapperNonce,
                        mortality: { mortal: true, period: 8 },
                    });

                    plans.push({
                        signer: pair,
                        signerName: name,
                        wrapperNonce,
                        expectedInnerNonce,
                        signedWrapperHex: signedWrapperHex.toLowerCase(),
                        signedInnerHex: signedInnerHex.toLowerCase(),
                    });
                }

                log(
                    `Submitting ${plans.length} shield wrappers at best #${submitHead} with NextKey hash ${nextKeyHash}`
                );

                await Promise.all(
                    plans.map(async (plan) => {
                        try {
                            plan.wrapperTxHash = (await client._request("author_submitExtrinsic", [
                                plan.signedWrapperHex,
                            ])) as string;
                        } catch (err: unknown) {
                            plan.submitError = err instanceof Error ? err.message : String(err);
                        }
                    })
                );

                const rejected = plans.filter((plan) => plan.submitError);
                for (const plan of rejected) {
                    log(`${plan.signerName}: wrapper rejected before inclusion: ${plan.submitError}`);
                }

                const scanFrom = submitHead + 1;
                const scanTo = submitHead + 8;
                await waitForBestBlockAtLeast(api, scanTo);

                const snapshots = new Map<number, BlockSnapshot>();
                for (let blockNumber = scanFrom; blockNumber <= scanTo; blockNumber++) {
                    snapshots.set(blockNumber, await getBlockSnapshot(polkadotJs, client, blockNumber));
                }

                for (const plan of plans) {
                    for (let blockNumber = scanFrom; blockNumber <= scanTo; blockNumber++) {
                        const snapshot = snapshots.get(blockNumber);
                        const wrapperExtrinsicIndex = snapshot?.extrinsics.indexOf(plan.signedWrapperHex) ?? -1;
                        if (snapshot && wrapperExtrinsicIndex >= 0) {
                            plan.wrapperBlock = snapshot;
                            plan.wrapperExtrinsicIndex = wrapperExtrinsicIndex;
                            break;
                        }
                    }
                }

                const accepted = plans.filter(
                    (plan): plan is BurstPlan & { wrapperBlock: BlockSnapshot; wrapperExtrinsicIndex: number } =>
                        plan.wrapperBlock !== undefined && plan.wrapperExtrinsicIndex !== undefined
                );
                if (accepted.length === 0) {
                    log("No shield wrappers were accepted in the scan window; no orphaned accepted wrappers observed.");
                    return;
                }

                const maxInspectBlock = Math.max(
                    ...accepted.map((plan) => plan.wrapperBlock.number + INSPECT_BLOCKS_AFTER_WRAPPER)
                );
                await waitForBestBlockAtLeast(api, maxInspectBlock);
                for (let blockNumber = scanTo + 1; blockNumber <= maxInspectBlock; blockNumber++) {
                    snapshots.set(blockNumber, await getBlockSnapshot(polkadotJs, client, blockNumber));
                }

                const orphaned: string[] = [];
                for (const plan of accepted) {
                    const wrapperBlock = plan.wrapperBlock;
                    const inspectBlocks: BlockSnapshot[] = [];
                    for (
                        let blockNumber = wrapperBlock.number;
                        blockNumber <= wrapperBlock.number + INSPECT_BLOCKS_AFTER_WRAPPER;
                        blockNumber++
                    ) {
                        inspectBlocks.push(
                            snapshots.get(blockNumber) ?? (await getBlockSnapshot(polkadotJs, client, blockNumber))
                        );
                    }

                    const innerBlock = inspectBlocks.find((block) => block.extrinsics.includes(plan.signedInnerHex));
                    const encryptedSubmitted = hasEvent(wrapperBlock, "EncryptedSubmitted");
                    const shieldOutcomeEvents = inspectBlocks
                        .flatMap((block) =>
                            SHIELD_OUTCOME_EVENTS.filter((eventName) => hasEvent(block, eventName)).map(
                                (eventName) => `#${block.number}:${eventName}`
                            )
                        )
                        .join(", ");
                    const shieldFailureEvents = inspectBlocks
                        .flatMap((block) =>
                            SHIELD_FAILURE_EVENTS.filter((eventName) => hasEvent(block, eventName)).map(
                                (eventName) => `#${block.number}:${eventName}`
                            )
                        )
                        .join(", ");
                    const nonceAfter = await getAccountNonce(api, plan.signer.address);
                    const innerNonceAdvanced = nonceAfter >= plan.expectedInnerNonce + 1;
                    const shieldId = getShieldEventId(wrapperBlock) ?? "<unparsed>";

                    log(
                        [
                            `${plan.signerName}: wrapper nonce ${plan.wrapperNonce}, expected inner nonce ${plan.expectedInnerNonce}`,
                            `tx ${plan.wrapperTxHash}, shield id ${shieldId}`,
                            `wrapper #${wrapperBlock.number}[${plan.wrapperExtrinsicIndex}], NextKey hash ${nextKeyHash}`,
                            `inner ${innerBlock ? `found in #${innerBlock.number}` : "not found"}`,
                            `shield outcomes ${shieldOutcomeEvents || "none"}`,
                            `nonce after ${nonceAfter} (${innerNonceAdvanced ? "advanced through inner" : "did not advance through inner"})`,
                            `wrapper events ${wrapperBlock.eventTexts.join(" | ")}`,
                        ].join("\n")
                    );

                    const hasExplicitFailure = shieldFailureEvents.length > 0;
                    if (encryptedSubmitted && !innerBlock && !hasExplicitFailure && !innerNonceAdvanced) {
                        orphaned.push(
                            [
                                `${plan.signerName} wrapper accepted without reveal`,
                                `wrapper nonce ${plan.wrapperNonce}, expected inner nonce ${plan.expectedInnerNonce}`,
                                `tx ${plan.wrapperTxHash}, shield id ${shieldId}`,
                                `wrapper #${wrapperBlock.number}[${plan.wrapperExtrinsicIndex}], NextKey hash ${nextKeyHash}`,
                                `inspected blocks #${wrapperBlock.number}..#${wrapperBlock.number + INSPECT_BLOCKS_AFTER_WRAPPER}`,
                            ].join("; ")
                        );
                    }
                }

                expect(orphaned, orphaned.join("\n")).toEqual([]);
            },
        });
    },
});
