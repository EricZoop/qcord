"use strict";

const {PQC} = require("./pqc");
const {sha3_256, sha3_512} = require("@noble/hashes/sha3.js");
const {ACTIVE_SCHEME, MAX_PACKED_FILE_SIZE} = require("./constants");
const {parameters} = require("./parameters");
const {binarySize} = require("./packet");
const DSA = require("./mldsa");
const config = require("./config");
const M = require("./mlkem");
const createUI = require("./ui");
const createContacts = require("./contacts");
const dismissOnBackdrop = require("./dialog");
const hex = bytes => Buffer.from(bytes).toString("hex");
const messageStep = 3, signatureStep = 4;
const stages = ["Recipient key", "Derive K", "Construct u, v", "Write message", "Sign & attach"];

module.exports = function getSettingsPanel(plugin, {onClose} = {}) {
    const R = BdApi.React, ui = createUI(R);
    const {h, p, button, field, formula, code, Icon, Tabs, Switch, Avatar, Variables, Values, ChallengeSampling, Sparkline, KeyParts, Polynomial} = ui;
    const math = text => h("code", {className: "qc-code qc-math", role: "math"}, text);
    const Contacts = createContacts(R, ui);
    const split = (left, right, className = "") => h("div", {className: `qc-split ${className}`}, h("section", {className: "qc-explanation"}, left), h("section", {className: "qc-visual"}, right));
    const jsonPreview = (wire, title, label, sizeLabel) => h(R.Fragment, null,
        h("div", {className: "qc-label-row"}, h("strong", null, title), h("small", {className: "qc-muted"}, sizeLabel)),
        h("pre", {className: "qc-json", tabIndex: 0, "aria-label": label}, wire));

    function OpenedMessage({result, onDismiss}) {
        const dialog = R.useRef(null);
        R.useEffect(() => {
            dialog.current.showModal(); const close = () => dialog.current?.close(); plugin.dialogs.add(close);
            const unbind = dismissOnBackdrop(dialog.current, close);
            return () => { plugin.dialogs.delete(close); unbind(); };
        }, []);
        return h("dialog", {ref: dialog, className: "qcord-dialog qc-opened-dialog", "aria-label": "Decrypted message", onClose: onDismiss},
            h("div", {className: "qc-panel"}, h("div", {className: "qc-label-row"}, h("span", {className: "qc-muted"}, result.source), h("div", {className: "qc-row"},
                button("Check Signature Challenge", () => plugin.openVerification(result), {className: "qc-quiet"}),
                button("Go Back", () => dialog.current.close(), {className: "qc-quiet", title: "Return to the main Qcord panel"}))),
                h("div", {className: `qc-plaintext qcord-message ${plugin.markupClass}`}, plugin.openedContent(result, plugin.currentChannel())),
                h("details", null, h("summary", null, h(Icon, {name: "chevron"}), "Derived K"), code(result.key))));
    }

    function Panel() {
        const [step, setStep] = R.useState(0), [text, setText] = R.useState("");
        const [media, setMedia] = R.useState([]), mediaPicker = R.useRef(null);
        const [channel, setChannel] = R.useState(() => plugin.currentChannel() || "");
        const [partners, setPartners] = R.useState(() => plugin.getSavedPartners());
        const [draft, setDraft] = R.useState(null), [messageReady, setMessageReady] = R.useState(false);
        const [signedDraft, setSignedDraft] = R.useState(null);
        const [opened, setOpened] = R.useState(null), [contactsTab, setContactsTab] = R.useState(null);
        const [busy, setBusy] = R.useState(false), [error, setError] = R.useState(""), [notice, setNotice] = R.useState("");
        const [attached, setAttached] = R.useState(false), [stopped, setStopped] = R.useState(!plugin.running);
        const [autoVerify, setAutoVerify] = R.useState(plugin.autoVerify === true);
        const [saveReceipts, setSaveReceipts] = R.useState(plugin.saveReceipts);
        const [autoEncrypt, setAutoEncrypt] = R.useState(plugin.autoEncrypt), [autoDecrypt, setAutoDecrypt] = R.useState(plugin.autoDecrypt);
        const [signaturePart, setSignaturePart] = R.useState("z"), [signatureIndex, setSignatureIndex] = R.useState(0);
        const [keyTab, setKeyTab] = R.useState("matrix"), [part, setPart] = R.useState("u");
        const [vectorIndex, setVectorIndex] = R.useState(0), [matrixCell, setMatrixCell] = R.useState(0), [coefficient, setCoefficient] = R.useState(0);
        const alive = R.useRef(true), ticket = R.useRef(0), pending = R.useRef(false), preview = R.useRef(null), filePicker = R.useRef(null);
        const row = partners.find(r => r.channel_id === channel);
        const scheme = row?.key_algorithm || config.load("active_kem") || ACTIVE_SCHEME, params = parameters(scheme), {k, du, dv} = params;
        const indices = Array.from({length: k}, (_, i) => i);
        const profile = row ? plugin.getPartnerProfile(row.user_id) : null;
        const publicInfo = R.useMemo(() => row ? M.publicTrace(PQC.createPublicKey(row.public_encaps).bytes, scheme) : null, [row?.public_encaps]);
        const derived = R.useMemo(() => {
            if (!draft) return null;
            const kr = sha3_512(Uint8Array.from([...draft.trace.m, ...sha3_256(PQC.createPublicKey(draft.public_encaps).bytes)]));
            try { return {k: hex(kr.slice(0, 32)), r: hex(kr.slice(32))}; } finally { kr.fill(0); }
        }, [draft?.trace.m, draft?.public_encaps]);
        const signing = R.useMemo(() => {
            if (step !== signatureStep || !signedDraft) return null;
            return plugin.verifyFileSignature({file: signedDraft.packet, scheme: signedDraft.scheme, channelId: channel, source: "Saved sender K"}, true, true).trace;
        }, [step, signedDraft]);
        R.useEffect(() => {
            const stop = () => { alive.current = false; ticket.current++; M.wipe(preview.current); setDraft(null); setSignedDraft(null); setStopped(true); };
            const reset = () => { invalidate(); setPartners([]); setText(""); setMedia([]); setOpened(null); setContactsTab(null); setStep(0); setNotice("New key ready. Share your public key with contacts."); };
            const modes = () => { setAutoEncrypt(plugin.autoEncrypt); setAutoDecrypt(plugin.autoDecrypt); setSaveReceipts(plugin.saveReceipts); setAutoVerify(plugin.autoVerify === true); };
            plugin.panels.add(stop); plugin.resets.add(reset); plugin.modeListeners.add(modes);
            return () => { alive.current = false; ticket.current++; M.wipe(preview.current); plugin.panels.delete(stop); plugin.resets.delete(reset); plugin.modeListeners.delete(modes); };
        }, []);
        R.useEffect(() => {
            let active = true;
            Promise.all([plugin.generateKeys(), plugin.generateSignatureKeys()]).catch(e => { if (active && alive.current) setError(e.message); });
            return () => { active = false; };
        }, []);
        function invalidate() { ticket.current++; M.wipe(preview.current); preview.current = null; setDraft(null); setSignedDraft(null); setMessageReady(false); setAttached(false); setError(""); setNotice(""); }
        async function run(task) {
            if (pending.current || !alive.current || !plugin.running) return;
            pending.current = true; setBusy(true); setError(""); setNotice("");
            try { await task(); } catch (e) { if (alive.current) setError(e.message); }
            finally { pending.current = false; if (alive.current) setBusy(false); }
        }
        async function prepare(target, fresh = false) {
            if (!row) throw new Error("Save your recipient's public key first.");
            if (draft && !fresh) { setStep(target); return; }
            invalidate(); const request = ++ticket.current;
            const result = await plugin.prepareEncapsulation(channel, scheme, text, {sign: false, media});
            if (!alive.current || request !== ticket.current) { M.wipe(result); return; }
            preview.current = result; setDraft(result); setMessageReady(text.length > 0 || media.length > 0); setStep(target);
        }
        const navigate = value => {
            if (value === step) return;
            if (value === signatureStep && !draft) { run(() => prepare(messageStep)); return; }
            if (value === signatureStep && messageReady && !signedDraft) {
                run(async () => {
                    const request = ticket.current;
                    const {scheme: signatureScheme} = await plugin.generateSignatureKeys();
                    if (!alive.current || request !== ticket.current) return;
                    setSignedDraft(plugin.serializeDraft(draft, {signatureScheme}));
                    setStep(value);
                });
                return;
            }
            if (value === 0 || draft) { setStep(value); return; }
            run(() => prepare(value));
        };
        const refreshed = () => { invalidate(); setPartners(plugin.getSavedPartners()); setStep(0); };
        function editMessage(value, files = media) {
            setText(value); setMedia(files); setAttached(false); setError(""); setMessageReady(false); setSignedDraft(null);
            try { const next = plugin.updateDraftMessage(preview.current, value, {sign: false, media: files}); preview.current = next; setDraft(next); setMessageReady(value.length > 0 || files.length > 0); }
            catch (e) { setError(e.message); }
        }
        async function addMedia(files) {
            const request = ticket.current;
            if (media.reduce((sum, file) => sum + file.bytes.length, 0) + files.reduce((sum, file) => sum + file.size, 0) >= MAX_PACKED_FILE_SIZE)
                throw new Error("Choose media totaling less than 20 MB to leave room for the encrypted envelope.");
            const additions = await Promise.all(files.map(async file => ({name: file.name, bytes: new Uint8Array(await file.arrayBuffer())})));
            if (alive.current && request === ticket.current) editMessage(text, [...media, ...additions]);
        }
        const vectorTiles = (polynomials, label, selected, select) => h("div", {className: "qc-vector-tiles", style: {gridTemplateColumns: `repeat(${polynomials.length}, minmax(0, 1fr))`}, "aria-label": `${label} vector`}, polynomials.map((values, i) => button(h(R.Fragment, null, h("span", null, `${label}[${i}]`), h(Sparkline, {values})), () => select(i), {key: i, "aria-pressed": selected === i})));
        let content;
        if (step === 0) {
            const selected = keyTab === "vector" ? publicInfo?.tHat[vectorIndex] : publicInfo?.aHat[Math.floor(matrixCell / k)][matrixCell % k];
            content = split(h(R.Fragment, null, h(Variables, {items: [["ek", "recipient's public key"], ["k / n / q", `${k} / 256 / 3329`], ["t̂", `${k} public polynomials`], ["ρ", "32-byte public seed"]]}),
                h("h3", null, "Read the recipient's key"), formula("ek = ByteEncode₁₂(t̂) ∥ ρ"), h(KeyParts, {k}),
                p(`This recipient uses ${params.label} (NIST category ${params.category}). The first ${384 * k} bytes encode t̂; the last 32 bytes are the seed ρ for the ${k} × ${k} matrix. Each polynomial takes 384 bytes, so (key length − 32) / 384 gives k. Lengths 800 / 1184 / 1568 identify ML-KEM-512 / 768 / 1024.`),
                math("Â[i,j] = SampleNTT(ρ ∥ byte(j) ∥ byte(i))"),
                !row && button("Add recipient's public key", () => setContactsTab("contacts"), {className: "qc-add-recipient"})),
            h(R.Fragment, null, h(Tabs, {label: "Public key views", items: [["matrix", "Matrix Â"], ["vector", "Vector t̂"], ["saved", "Encoded key"]], value: keyTab, onChange: setKeyTab}),
                keyTab === "saved" ? h(R.Fragment, null, field("Saved public_encaps", h("textarea", {rows: 5, readOnly: true, value: row?.public_encaps || "Save a recipient key to inspect its bytes."})), p(`${params.publicBytes} raw bytes · ${4 * Math.ceil(params.publicBytes / 3)} Base64 characters`)) :
                h(R.Fragment, null, keyTab === "matrix" ? h("div", {className: "qc-matrix", style: {gridTemplateColumns: `repeat(${k}, minmax(0, 1fr))`}, "aria-label": "Public matrix A hat"}, indices.flatMap(i => indices.map(j => button(h(R.Fragment, null, h("span", null, `Â[${i},${j}]`), h(Sparkline, {values: publicInfo?.aHat[i][j]})), () => setMatrixCell(i * k + j), {key: `${i}-${j}`, "aria-pressed": matrixCell === i * k + j, disabled: !publicInfo})))) :
                    vectorTiles(publicInfo?.tHat || indices.map(() => []), "t̂", vectorIndex, setVectorIndex),
                    selected ? h(Polynomial, {values: selected, name: keyTab === "vector" ? `t̂[${vectorIndex}] · NTT` : `Â[${Math.floor(matrixCell / k)},${matrixCell % k}] · NTT`}) : h("div", {className: "qc-awaiting"}, p("Each cell is a polynomial of 256 coefficients."), p("Your recipient's values appear here after you save their key.")))));
        }
        if (step === 1 && draft) {
            content = split(h(R.Fragment, null, h(Variables, {items: [["m", "fresh random 32 bytes"], ["ek", `recipient key · ${params.publicBytes} bytes`], ["H", "SHA3-256"], ["G", "SHA3-512"]]}),
                h("h3", null, "Derive the shared key"), p("m is 32 fresh random bytes from the browser’s cryptographically secure random generator (crypto.getRandomValues). Sample fresh m draws a new value and rebuilds the encapsulation."), formula("(K, r) = G(m ∥ H(ek))"),
                p("Hash the entire public key. Split G's 64-byte output: the first 32 bytes are K; the last 32 are the noise seed r."),
                button(h(R.Fragment, null, h(Icon, {name: "reset"}), "Sample fresh m"), () => run(() => prepare(1, true)), {disabled: busy, className: "qc-action", title: "Generate fresh randomness and rebuild this encapsulation"}),
                formula("μ = Decompress₁(ByteDecode₁(m))"), p("μ encodes m as 256 coefficients: a 0 bit becomes 0, a 1 bit becomes 1665.")),
            h(R.Fragment, null, h(Values, {items: [["Random input m", hex(draft.trace.m)], ["Shared key K", derived.k], ["Sampling seed r", derived.r]]}), h(Polynomial, {values: draft.trace.mu, name: "μ · encoded m"})));
        }
        if (step === 2 && draft) {
            const t = draft.trace, i = vectorIndex, j = coefficient, values = part === "u" ? t.u[i] : t.v;
            const product = part === "u" ? M.mod(values[j] - t.e1[i][j]) : M.mod(values[j] - t.e2[j] - t.mu[j]);
            content = split(h(R.Fragment, null, h(Variables, {items: [["r", "32-byte sampling seed from step 2"], ["Â / t̂", "recipient public polynomials in NTT form"], ["u / v", `${k} polynomials / one polynomial`], ["μ", "m encoded as coefficients 0 or 1665"]]}),
                h("section", {className: "qc-sampling", "aria-label": "Noise sampling from r"},
                    h("h3", null, "Sample the mask and noise"),
                    h("small", null, "PRF expands r using counter N. CBD maps the bytes to small coefficients."),
                    h("div", {className: "qc-noise-paths"}, [["y", "Mask for u and v", params.eta1, indices.join(", ")], ["e₁", "Noise for u", params.eta2, indices.map(i => k + i).join(", ")], ["e₂", "Noise for v", params.eta2, String(2 * k)]].map(([symbol, purpose, eta, nonces]) => h("div", {key: symbol}, h("strong", null, symbol), h("span", null, purpose), h("span", null, `CBD η = ${eta}`), h("small", null, `Nonce N = ${nonces}`))))),
                h("div", {className: "qc-construction-equations"}, formula("u = NTT⁻¹(Âᵀ ∘ ŷ) + e₁"), formula("v = NTT⁻¹(t̂ᵀ ∘ ŷ) + μ + e₂"),
                    h("small", null, "Both products use ŷ = NTT(y). Add the noise after the inverse NTT.")),
                math(part === "u" ? `u[${i}][${j}] = (${product} + ${t.e1[i][j]}) mod 3329 = ${values[j]}` : `v[${j}] = (${product} + ${t.mu[j]} + ${t.e2[j]}) mod 3329 = ${values[j]}`),
                h("div", {className: "qc-compression"}, h("span", null, "Compressed for the file"), h("strong", null, `${values[j]} → ${M.compress(values[j], part === "u" ? du : dv)}`), h("small", null, `${part === "u" ? du : dv} bits`)),
                h("details", {className: "qc-noise-details"}, h("summary", null, h(Icon, {name: "chevron"}), "Sampled coefficients"), code(`y[${i}]: ${t.rVector[i].slice(0, 12).join(", ")} …\ne₁[${i}]: ${t.e1[i].slice(0, 12).join(", ")} …\ne₂: ${t.e2.slice(0, 12).join(", ")} …`))),
            h(R.Fragment, null, h(Values, {items: [["Sampling seed r", derived.r]]}), h(Tabs, {label: "Ciphertext components", items: [["u", "Compute u"], ["v", "Compute v"]], value: part, onChange: setPart}),
                part === "u" ? vectorTiles(t.u, "u", i, setVectorIndex) : h("figure", {className: "qc-single-polynomial", "aria-label": "v polynomial overview"}, h("figcaption", null, h("strong", null, "v"), h("small", null, "One polynomial · 256 coefficients")), h(Sparkline, {values: t.v})),
                h(Polynomial, {values, name: part === "u" ? `u[${i}] · before compression` : "v · before compression", index: j, onIndexChange: setCoefficient}),
                h("span", {className: "qc-muted"}, "The compressed values match the library's ciphertext byte for byte.")), "qc-construction");
        }
        if (step === signatureStep && !signedDraft) {
            content = split(p("Write a message in step 4 to create and review its signature."));
        }
        if (step === signatureStep && signedDraft && signing) {
            const sigma = signedDraft.packet.signature_sigma, sp = DSA.parameters(DSA.schemeOf(sigma));
            const selected = Math.min(signatureIndex, (signaturePart === "z" ? sp.l : sp.k) - 1);
            const values = signaturePart === "z" ? sigma.z[selected] : signaturePart === "h" ? Array.from({length: 256}, (_, i) => Number(sigma.h[selected].includes(i))) : signing.c;
            const explanations = {
                z: h(R.Fragment, null,
                    h("h3", null, "How the signature is made"),
                    p("Start with a temporary signing mask y. Multiply it by the public matrix A and keep the high bits as the commitment. Hash that commitment together with the message representative μ to get the challenge seed c̃."),
                    p("Turn the seed into a challenge c, then use c and the signing secret s₁ to make the response z. The mask y hides the secret contribution. The attachment carries c̃, z, and hints h that help recover the commitment."),
                    h(Variables, {items: [["y", "temporary private ML-DSA mask"], ["s₁", "secret vector from KeyGen"], ["c", "challenge polynomial"], ["z", "masked response"]]}),
                    formula("z = y + cs₁"),
                    h("details", {className: "qc-signature-math"},
                        h("summary", null, h(Icon, {name: "chevron"}), "Why the response works"),
                        p("With the full key vector t = As₁ + s₂, subtracting ct from Az cancels the terms containing As₁. That leaves Ay with a small correction."),
                        formula("Az − ct = A(y + cs₁) − c(As₁ + s₂)"),
                        formula("Az − ct = Ay − cs₂"))),
                h: h(R.Fragment, null,
                    h("h3", null, "Help the verifier recover the commitment"),
                    p("The verifier starts with the rounded public key, so some of the reconstructed high bits need an adjustment. The signer adds hints h that mark where to adjust them. UseHint uses those marks to recover the commitment."),
                    h(Variables, {items: [["t₁ / t₀", "high part / low part of t"], ["w′", "verifier’s approximate commitment"], ["h", "positions that need an adjustment"], ["w′₁", "recovered high bits"]]}),
                    formula("w′₁ = UseHint(h, w′)"),
                    h("details", {className: "qc-signature-math"},
                        h("summary", null, h(Icon, {name: "chevron"}), "How the signer computes the hints"),
                        p("The rounded public vector adds ct₀ to the approximation. MakeHint marks the positions where subtracting it changes the high bits."),
                        formula("w′ = Az − c · t₁ · 2ᵈ = w − cs₂ + ct₀"),
                        formula("h = MakeHint(−ct₀, w′)"))),
                c: h(R.Fragment, null,
                    h("h3", null, "Bind the challenge to the message"),
                    p("Pack the high bits w₁ into bytes with w₁Encode. Hash μ, the message representative, together with those bytes to get the challenge seed c̃."),
                    h(Variables, {items: [["μ", "hash of the public key hash and formatted envelope"], ["w₁", "high bits of the commitment product Ay"], ["c̃", `${sp.challengeBytes}-byte challenge seed`], ["c", "challenge polynomial derived from c̃"]]}),
                    formula("w = Ay,   w₁ = HighBits(w)"),
                    formula("c̃ = H(μ ∥ w₁Encode(w₁), λ/4)"),
                    h(ChallengeSampling, {tau: sp.tau})),
                file: h(R.Fragment, null, h("h3", null, "Review the signed attachment"),
                    p("The file carries the encrypted message and three signature values. The challenge seed c̃ ties the signature to the message. The response z and hints h let the recipient rebuild the commitment using your saved public signature key."),
                    p(`Attach .qcord stages the packed binary file in Discord (${signedDraft.attachment.length.toLocaleString()} bytes).`))
            };
            content = split(explanations[signaturePart],
            h(R.Fragment, null,
                h(Tabs, {label: "Signature review", items: [["z", "Response z"], ["h", "Hints h"], ["c", "Challenge c"], ["file", "Attachment preview"]], value: signaturePart, onChange: value => { setSignaturePart(value); setSignatureIndex(0); }}),
                signaturePart === "file" ? jsonPreview(signedDraft.wire, "Signed draft", "Signed attachment preview",
                    `.qcord upload size · ${signedDraft.attachment.length.toLocaleString()} bytes`) : h(R.Fragment, null,
                h(Values, {items: [["Message representative μ", hex(signing.mu)], ["Challenge seed c̃", hex(Buffer.from(sigma.c_tilde, "base64"))]]}),
                signaturePart !== "c" && h("div", {className: "qc-row qc-verification-rows", "aria-label": "Signature polynomial"}, Array.from({length: signaturePart === "z" ? sp.l : sp.k}, (_, i) => button(`${signaturePart}[${i}]`, () => setSignatureIndex(i), {key: i, "aria-pressed": selected === i}))),
                h(Polynomial, {values, name: signaturePart === "c" ? "c · sparse challenge" : `${signaturePart}[${selected}] · ${signaturePart === "z" ? "masked response" : "hint bits"}`, signed: signaturePart !== "h", modulus: signaturePart === "h" ? 2 : DSA.Q}),
                p(signaturePart === "h" ? `${sigma.h[selected].length} hint bits set. Stored as positions: ${sigma.h[selected].join(", ") || "none"}.` : signaturePart === "c" ? `${sp.tau} nonzero coefficients, each +1 or −1, derived from c̃.` : `${sp.l} response polynomials, each with 256 signed coefficients.`))), "qc-signing");
        }
        if (step === messageStep && draft) {
            content = split(h(R.Fragment, null, h(Variables, {items: [["K", "32-byte shared secret"], ["nonce", "12 fresh random bytes"], ["tag", "16-byte authentication tag"]]}),
                h("h3", null, "Write the encrypted message"),
                field("Message", h("textarea", {className: "qc-message-input", rows: 5, maxLength: 64000, value: text, disabled: busy, placeholder: "Your message… Discord Markdown is supported.", onChange: e => editMessage(e.target.value)})),
                h("section", {"aria-label": "File attachments"},
                    h("div", {className: "qc-row"}, h("strong", null, "File attachments"),
                        button("Add files", () => mediaPicker.current.click(), {disabled: busy})),
                    h("input", {ref: mediaPicker, hidden: true, type: "file", multiple: true,
                        "aria-label": "Choose files", onChange: e => {
                            const files = Array.from(e.target.files || []); e.target.value = "";
                            if (files.length) run(() => addMedia(files));
                        }}),
                    media.map((file, index) => h("div", {className: "qc-row", key: index}, h("span", null, file.name),
                        button("Remove", () => editMessage(text, media.filter((_, i) => i !== index)),
                            {disabled: busy, "aria-label": `Remove ${file.name}`})))),
                math("AES-256-GCM(K, nonce, payload) → ciphertext + tag"),
                p("Text and selected media share one encrypted payload. Select Next to sign it.")),
            jsonPreview(draft.wire, "Encrypted draft", "Unsigned draft JSON",
                `Estimated .qcord size · ${binarySize(draft.packet, config.load("active_dsa")).toLocaleString()} bytes`));
        }
        if (stopped) return h("div", {className: "qc-panel"}, p("Qcord is stopped. Enable it and reopen the panel."));
        return h("div", {className: "qc-panel qc-composer"},
            h("header", {className: "qc-toolbar"},
                button(h(R.Fragment, null, profile && h(Avatar, {profile}), h("span", null, h("strong", null, profile?.displayName || "Select Recipient"), h("small", null, profile?.username || "Save their public key"))), () => setContactsTab("contacts"), {className: "qc-recipient", "aria-label": profile ? "Choose recipient" : "Select Recipient"}),
                button(h(R.Fragment, null, h(Icon, {name: "keys"}), "Your keys"), () => setContactsTab("keys"), {className: "qc-panel-button", "aria-label": "Your keys"}),
                h("div", {className: "qc-mode-controls"}, h(Switch, {label: "Auto encrypt", checked: autoEncrypt, disabled: !plugin.sendHookReady, title: plugin.sendHookReady ? "Turn composer text and attachments into a reviewed .qcord file" : "Unavailable in this Discord build", onChange: value => run(async () => plugin.setAutomatic("encrypt", value))}),
                    h(Switch, {label: "Auto decrypt", checked: autoDecrypt, onChange: value => run(async () => plugin.setAutomatic("decrypt", value))}),
                    h(Switch, {label: "Auto verify", checked: autoVerify, title: "Verify decrypted messages using saved signature public keys", onChange: value => run(async () => plugin.setAutomatic("verify", value))}),
                    h(Switch, {label: "Save receipts", checked: saveReceipts, title: "Save keys to reopen your sent messages on this device", onChange: value => run(async () => plugin.setSaveReceipts(value))})),
                onClose && button("Exit", onClose, {className: "qc-quiet qc-exit", "aria-label": "Exit Qcord", title: "Exit Qcord and return to chat"})),
            h(Tabs, {label: "Encapsulation steps", items: stages.map((name, i) => [i, `${i + 1}. ${name}`]), value: step, onChange: navigate, disabled: busy}),
            h("main", {className: "qc-main", role: "tabpanel", "aria-label": `${stages[step]} stage`, "aria-busy": busy}, content),
            h("footer", {className: "qc-footer"}, button("Previous step", () => navigate(step - 1), {disabled: busy || step === 0}),
                h("div", {className: "qc-feedback"}, h("div", {role: "alert", className: "qc-error"}, error), h("div", {role: "status"}, busy ? "Working…" : notice)),
                button(h(R.Fragment, null, h(Icon, {name: "upload"}), "Open .qcord file"), () => filePicker.current.click(), {className: "qc-quiet qc-open-file", title: "Decrypt a downloaded .qcord file on this device", disabled: busy}),
                h("input", {ref: filePicker, hidden: true, type: "file", accept: ".qcord", "aria-label": "Open saved .qcord file", onChange: e => {
                    const file = e.target.files?.[0]; e.target.value = "";
                    if (file) run(async () => { if (file.size > MAX_PACKED_FILE_SIZE) throw new Error("Qcord file is too large."); const result = await plugin.openFile(await file.arrayBuffer(), channel, /^\d+\.qcord$/i.test(file.name) ? Number(file.name.split(".")[0]) : null); if (alive.current) setOpened(result); });
                }}),
                step < signatureStep ? button("Next", () => navigate(step + 1), {className: "qc-primary", disabled: busy || !row || (step === messageStep && !messageReady)}) : button(attached ? "Attached" : "Attach .qcord", () => run(async () => { await plugin.stageDraft(signedDraft); if (alive.current) { setAttached(true); setNotice("Ready in Discord. Press Send to share."); } }), {className: "qc-primary", disabled: busy || attached || !signedDraft})),
            opened && h(OpenedMessage, {result: opened, onDismiss: () => setOpened(null)}),
            contactsTab && h(Contacts, {key: contactsTab, plugin, channel, view: contactsTab, onClose: () => setContactsTab(null), onChanged: refreshed,
                onSignatureModeChanged: () => { setSignedDraft(null); if (step === signatureStep) setStep(messageStep); },
                onSelect: id => { invalidate(); setChannel(id); setVectorIndex(0); setMatrixCell(0); setPartners(plugin.getSavedPartners()); setStep(0); }}));
    }
    return h(Panel);
};
