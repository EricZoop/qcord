"use strict";

const os = require("node:os");
const {createInterface} = require("node:readline");
const {cases, envelopeSizes} = require("./workloads.cjs");
const qcord = require("../package.json");
const emit = value => console.log(JSON.stringify(value));

async function main() {
    const [id, ...args] = process.argv.slice(2);
    if (id === "--envelope-sizes") {
        emit(envelopeSizes());
        return;
    }
    if (id === "--list") {
        const cpu = os.cpus()[0];
        emit({cases: Object.values(cases).map(entry => entry.meta), environment: {
            os: `${os.type()} ${os.release()}`, arch: os.arch(), cpu: cpu?.model || "Unknown CPU",
            ram_bytes: os.totalmem(),
            node_version: process.version, noble_version: qcord.dependencies["@noble/post-quantum"]
        }});
        return;
    }
    const [sampleArg, iterationArg, warmupArg, mode] = args;
    const diagnostics = mode === "diagnostics";
    const samples = Number(sampleArg), iterations = Number(iterationArg), warmup = Number(warmupArg);
    const work = cases[id].prepare();
    let output;
    const batch = count => { for (let i = 0; i < count; i++) output = work(); };
    batch(warmup);

    const measurements = [];
    for (let i = 0; i < samples; i++) {
        output = undefined;
        if (diagnostics) global.gc();
        const before = diagnostics ? process.memoryUsage() : undefined;
        const start = process.hrtime.bigint();
        batch(iterations);
        const wall_ns = Number(process.hrtime.bigint() - start);
        const after = diagnostics ? process.memoryUsage() : undefined;
        if (output === undefined || output === false) throw new Error("Benchmark workload failed");
        measurements.push({wall_ns, before, after});
    }
    if (!diagnostics) { emit({measurements}); return; }
    // The second pass brackets one long batch for OS cycles and hardware counters.
    // No memory probes or forced GC run inside this pass.
    const reader = createInterface({input: process.stdin});
    const command = reader[Symbol.asyncIterator]();
    output = undefined;
    const next = command.next();
    emit({measurements});
    const request = (await next).value;
    if (request) {
        const count = Number(request);
        const start_utc = new Date().toISOString();
        const cpuStart = process.cpuUsage();
        const start = process.hrtime.bigint();
        batch(count);
        const wall_ns = Number(process.hrtime.bigint() - start);
        const cpu = process.cpuUsage(cpuStart);
        if (output === undefined || output === false) throw new Error("Counter workload failed");
        emit({start_utc, end_utc: new Date().toISOString(), wall_ns, cpu});
    }
    reader.close();
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });
