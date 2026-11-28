"use strict";

const createUI = require("./ui");
const DSA = require("./mldsa");
const hex = bytes => Buffer.from(bytes).toString("hex");

module.exports = function verificationPanel(plugin, result, {onClose, onUpdate, downloadUrl} = {}) {
    const R = BdApi.React, {h, p, button, field, formula, code, Icon, Tabs, Variables, Values, ChallengeSampling, Polynomial} = createUI(R);
    const stages = ["Sender key", "Rebuild commitment", "Check challenge"];
    function Panel() {
        const [step, setStep] = R.useState(0), [row, setRow] = R.useState(0);
        const [verification, setVerification] = R.useState(null), [error, setError] = R.useState("");
        R.useEffect(() => {
            let active = true;
            const timer = setTimeout(() => {
                try {
                    const value = plugin.verifyFileSignature(result, true, true);
                    if (active) { setVerification(value); }
                } catch (e) { if (active) setError(e.message); }
            }, 0);
            return () => { active = false; clearTimeout(timer); };
        }, []);
        R.useEffect(() => {
            if (verification && (step === 2 || !verification.trace)) onUpdate?.(verification);
        }, [step, verification]);
        const t = verification?.trace, params = t && DSA.parameters(verification.scheme);
        const sigma = result.file.signature_sigma;
        const status = verification?.status || "checking";
        const title = status === "verified" ? "Signature verified" : status === "failed" ? "Signature failed" : status === "checking" ? "Checking signature…" : "Signature not verified";
        let left, right;
        if (!verification || !t) {
            left = h(R.Fragment, null, h("h3", null, title), p(error || verification?.reason || "Checking the saved sender key and the signature…"));
            right = p("The walkthrough needs a signed file and the sender's matching public signature key saved locally. The file itself cannot choose a trusted key.");
        } else if (step === 0) {
            left = h(R.Fragment, null,
                h("h3", null, "Read the signature and sender key"),
                p("Qcord reads three values from the attachment. The challenge seed c̃ is the hash to check, the response z helps reconstruct the commitment, and the hints h mark adjustments to its high bits."),
                p("The verifier uses those values and the sender’s saved public key to rebuild the commitment. Hashing it with the same message representative should give the same challenge seed."),
                h(Variables, {items: [["pk = (ρ, t₁)", `${params.label} · NIST category ${params.category}`], ["d", "13 low bits per coefficient"], ["k / ℓ", `${params.k} rows / ${params.l} columns in A`], ["σ = (c̃, z, h)", `${verification.signatureBytes} encoded bytes`]]}),
                h("details", {className: "qc-signature-math"},
                    h("summary", null, h(Icon, {name: "chevron"}), "How the public key is used"),
                    p("ExpandA uses the public seed ρ to rebuild A. Qcord uses an empty signing context, so the ML-DSA message M′ begins with two zero bytes followed by the signed envelope M. Here H is SHAKE256 and the second argument is the output length in bytes."),
                    formula("A = ExpandA(ρ)"),
                    formula("M′ = 0x00 ∥ 0x00 ∥ M"),
                    formula("tr = H(pk, 64)"),
                    formula("μ = H(tr ∥ M′, 64)")));
            right = h(R.Fragment, null,
                field("Saved public signature key", h("textarea", {readOnly: true, rows: 4, value: verification.publicKey})),
                h("small", {className: "qc-muted"}, verification.keySource),
                h("div", {className: "qc-keyparts qc-signature-parts"},
                    h("div", null, h("strong", null, "ρ seed"), h("span", null, "32 bytes")),
                    h("div", null, h("strong", null, "Encoded t₁"), h("span", null, `${320 * params.k} bytes · ${params.k} polynomials`))),
                h(Values, {items: [["Public seed ρ", hex(t.rho)], ["Public key hash tr", hex(t.tr)], ["Message representative μ", hex(t.mu)]]}));
        } else if (step === 1) {
            left = h(R.Fragment, null,
                h("h3", null, "Rebuild the signer's commitment"),
                p("The signer used y, a temporary vector of random-looking numbers, to hide the secret s₁ in the response z. The verifier can recover the commitment’s high bits using z and the public key."),
                p("Recover c from the challenge seed. Combine c, the response z, and the rounded public key to get close to the signer’s Ay. Apply the hints to recover the original commitment’s high bits."),
                formula("w′ = Az − c · t₁ · 2ᵈ  (mod q)"),
                formula("w′₁ = UseHint(h, w′)"),
                h(Variables, {items: [["c̃", "challenge seed from the signature"], ["z", "masked response from the signature"], ["t₁", "high part of t from the public key"], ["h", "hint bits from the signature"]]}),
                h("details", {className: "qc-signature-math"},
                    h("summary", null, h(Icon, {name: "chevron"}), "Why the reconstruction works"),
                    p("To generate y, the signer hashes a secret from the signing key, 32 fresh random bytes, and μ. ExpandMask uses SHAKE256 and a counter to turn that seed into bounded coefficients. If the attempt fails, the signer advances the counter and tries a new y."),
                    formula("ρ″ = H(K ∥ rnd ∥ μ, 64)"),
                    formula("y = ExpandMask(ρ″, κ)"),
                    formula("w = Ay,   w₁ = HighBits(w)"),
                    h(ChallengeSampling, {tau: params.tau}),
                    formula("z = y + cs₁,   t = As₁ + s₂"),
                    formula("Az − ct = Ay − cs₂"),
                    formula("w′ = Ay − cs₂ + ct₀"),
                    p("With the full vector t, the terms containing As₁ cancel. Using the rounded t₁ · 2ᵈ leaves the extra ct₀ term. UseHint adjusts the high bits at the positions marked by h."),
                    p("Qcord does the polynomial products and subtraction in NTT form, then applies the inverse NTT before UseHint.")));
            right = h(R.Fragment, null,
                h("div", {className: "qc-row qc-verification-rows", "aria-label": "Commitment polynomial"}, Array.from({length: params.k}, (_, i) => button(`w′₁[${i}]`, () => setRow(i), {key: i, "aria-pressed": row === i}))),
                h(Polynomial, {values: t.w1[row], name: `w′₁[${row}] · reconstructed high bits`, modulus: (DSA.Q - 1) / (2 * params.gamma2)}),
                code(`h[${row}] · nonzero positions: ${sigma.h[row].join(", ") || "none"}`),
                h("details", null, h("summary", null, h(Icon, {name: "chevron"}), "Approximate commitment before UseHint"), code(t.wApprox[row].join(", "))));
        } else {
            left = h(R.Fragment, null, h("h3", null, "Compare the challenge hashes"),
                p("Repeat the signer’s hash with the recovered commitment and μ from the received message."),
                formula("c̃′ = H(μ ∥ w₁Encode(w′₁), λ/4)"),
                p("w₁Encode packs the recovered high bits into bytes. SHAKE256 hashes μ followed by those bytes."),
                p(`λ (“lambda”) is the design security parameter in bits. The challenge hash is 2λ bits long, or λ/4 bytes. For ${params.label}, λ = ${params.challengeBytes * 4}, so SHAKE256 returns ${params.challengeBytes} bytes.`),
                p("The two challenge hashes must match. The largest absolute coefficient in z must be below its limit, and the number of set hint bits must stay within its limit."));
            right = h(R.Fragment, null,
                field("Received challenge c̃", h("textarea", {"aria-label": "Received challenge c tilde", readOnly: true, rows: 2, value: hex(Buffer.from(t.expected, "base64"))})),
                field("Recomputed challenge c̃′", h("textarea", {"aria-label": "Recomputed challenge c tilde prime", readOnly: true, rows: 2, value: hex(Buffer.from(t.computed, "base64"))})),
                h(Variables, {items: [["c̃′ = c̃", t.computed === t.expected ? "Match" : "Mismatch"], ["‖z‖∞ < γ₁ − β", `${t.zNorm} < ${t.zBound} · ${t.zNorm < t.zBound ? "Pass" : "Fail"}`], ["weight(h) ≤ ω", `${t.hintCount} ≤ ${t.hintBound} · ${t.hintCount <= t.hintBound ? "Pass" : "Fail"}`], ["Saved-key verification", status === "verified" ? "Pass" : "Fail"]]}),
                p(verification.reason),
                h("div", {className: "qc-verification-result", "data-status": status, role: "status"}, h(Icon, {name: status === "verified" ? "check" : "shieldX"}), h("strong", null, title)));
        }
        return h("div", {className: "qc-panel qc-composer qc-verifier"},
            h("header", {className: "qc-label-row"}, h("h3", null, "Check Signature Challenge"), button("Go Back", onClose, {className: "qc-quiet"})),
            h(Tabs, {label: "Signature verification steps", items: stages.map((name, i) => [i, `${i + 1}. ${name}`]), value: step, onChange: setStep}),
            h("main", {className: "qc-main", "aria-busy": !verification && !error}, h("div", {className: "qc-split"}, h("section", {className: "qc-explanation"}, left), h("section", {className: "qc-visual"}, right))),
            h("footer", {className: "qc-footer"}, button("Previous step", () => setStep(step - 1), {disabled: step === 0}),
                h("span", {className: "qc-feedback", role: "status"}, error || verification?.reason || "Checking…"),
                downloadUrl && h("a", {className: "qc-file-link qc-quiet", href: downloadUrl, download: true}, h(Icon, {name: "download"}), "Download .qcord"),
                step < 2 ? button("Next", () => setStep(step + 1), {className: "qc-primary", disabled: !t}) : button("Done", onClose, {className: "qc-primary"})));
    }
    return h(Panel);
};
