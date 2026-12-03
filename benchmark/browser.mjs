import {createServer} from "node:http";
import {fileURLToPath} from "node:url";
import {build} from "esbuild";
import {launchBrowser} from "../scripts/browser.mjs";

const [id, iterations, sampleCount, warmup] = process.argv.slice(2);
let server, browser;
try {
    const bundle = await build({bundle: true, platform: "browser", write: false, stdin: {
        resolveDir: fileURLToPath(new URL(".", import.meta.url)), loader: "js",
        contents: 'globalThis.Buffer = require("buffer").Buffer; globalThis.workloads = require("./workloads.cjs");'
    }});
    server = createServer((request, response) => {
        response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        response.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
        if (request.url === "/workload.js") {
            response.setHeader("Content-Type", "text/javascript");
            response.end(bundle.outputFiles[0].contents);
        } else {
            response.setHeader("Content-Type", "text/html");
            response.end('<!doctype html><meta charset="utf-8"><title>Qcord memory benchmark</title><script src="/workload.js"></script>');
        }
    });
    await new Promise((resolve, reject) => server.listen(0, "127.0.0.1", resolve).once("error", reject));
    browser = await launchBrowser({args: ["--enable-blink-features=ForceEagerMeasureMemory"]});
    const page = await browser.newPage();
    await page.goto(`http://127.0.0.1:${server.address().port}`);
    const data = await page.evaluate(async ({id, iterations, sampleCount, warmup}) => {
        if (warmup) {
            const work = globalThis.workloads.cases[id].prepare();
            let last;
            const batch = count => {
                for (let i = 0; i < count; i++) last = work();
            };
            batch(warmup);
            const samples = [];
            for (let i = 0; i < sampleCount; i++) {
                const start = performance.now();
                batch(iterations);
                samples.push((performance.now() - start) / iterations);
            }
            globalThis.lastBenchmarkOutput = last;
            const result = {status: "ok", samples};
            if (id === "aes-256-gcm.decrypt") {
                try {
                    const decrypt = await globalThis.workloads.prepareWebCryptoDecryption();
                    const nativeBatch = async count => {
                        for (let i = 0; i < count; i++) last = await decrypt();
                    };
                    await nativeBatch(warmup);
                    result.webcrypto_samples = [];
                    for (let i = 0; i < sampleCount; i++) {
                        const start = performance.now();
                        await nativeBatch(iterations);
                        result.webcrypto_samples.push((performance.now() - start) / iterations);
                    }
                    globalThis.lastBenchmarkOutput = last;
                } catch (error) { result.webcrypto_note = error.message; }
            }
            return result;
        }
        if (!isSecureContext || !crossOriginIsolated || !performance.measureUserAgentSpecificMemory) {
            return {status: "unavailable", note: "The browser did not expose the API in this context"};
        }
        const measure = async () => {
            let timer;
            try {
                const result = await Promise.race([performance.measureUserAgentSpecificMemory(),
                    new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("Browser memory sample timed out")), 8000); })]);
                return result.bytes;
            } finally { clearTimeout(timer); }
        };
        const work = globalThis.workloads.cases[id].prepare();
        for (let i = 0; i < iterations; i++) work();
        const samples = [];
        try {
            for (let i = 0; i < sampleCount; i++) {
                globalThis.lastBenchmarkOutput = undefined;
                const before = await measure();
                for (let j = 0; j < iterations; j++) globalThis.lastBenchmarkOutput = work();
                samples.push({before, after: await measure()});
            }
        } catch (error) { return {status: "unavailable", note: error.message}; }
        return {status: "ok", samples};
    }, {id, iterations: Number(iterations), sampleCount: Number(sampleCount), warmup: Number(warmup)});
    console.log(JSON.stringify({...data, browser_version: browser.version()}));
} catch (error) {
    console.log(JSON.stringify({status: "unavailable", note: error.message}));
} finally {
    try { await browser?.close(); }
    finally { if (server?.listening) await new Promise(resolve => server.close(resolve)); }
}
