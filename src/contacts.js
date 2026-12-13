"use strict";

const {PQC} = require("./pqc");
const {sha3_256} = require("@noble/hashes/sha3.js");
const {parameters, PARAMETER_SETS} = require("./parameters");
const DSA = require("./mldsa");
const config = require("./config");
const dismissOnBackdrop = require("./dialog");
const raw = key => Buffer.from(key.bytes).toString("base64");
// Both parameter sets are encoded by the fixed lengths of their raw public keys.
const fingerprint = (encaps, signature) => Buffer.from(sha3_256(Buffer.concat([encaps, Buffer.from(signature, "base64")]))).toString("hex");
const kemSchemes = Object.keys(PARAMETER_SETS);
const nextMode = (schemes, current) => schemes[(schemes.indexOf(current) + 1) % schemes.length];
function keyMode(text, detect) {
    if (!text.trim()) return "No key entered";
    try { return detect(text); }
    catch { return "Mode not recognized"; }
}

module.exports = function createContacts(R, ui) {
    const {h, button, field, p, formula, Icon, Avatar} = ui;
    const saveLabel = (label = "Save") => h(R.Fragment, null, h(Icon, {name: "save"}), label);
    const clearLabel = label => h(R.Fragment, null, h(Icon, {name: "trash"}), label);
    return function Contacts({plugin, channel, view = "contacts", onSelect, onChanged, onSignatureModeChanged, onClose}) {
        const [level, setLevel] = R.useState(() => config.load("active_kem"));
        const [signatureLevel, setSignatureLevel] = R.useState(() => config.load("active_dsa"));
        const [kemKeys, setKemKeys] = R.useState(null), [signatureKeys, setSignatureKeys] = R.useState(null);
        const ownKeys = kemKeys?.scheme === level ? kemKeys : null;
        const ownSignature = signatureKeys?.scheme === signatureLevel ? signatureKeys : null;
        const keyParams = parameters(level), sigParams = DSA.parameters(signatureLevel);
        const activeKem = config.load("active_kem"), activeDsa = config.load("active_dsa");
        const [signatureText, setSignatureText] = R.useState("");
        const tab = view, [query, setQuery] = R.useState("");
        const [rows, setRows] = R.useState(() => plugin.getSavedPartners()), [selected, setSelected] = R.useState(channel || plugin.currentChannel());
        const [keyText, setKeyText] = R.useState("");
        const [signatureRevealed, setSignatureRevealed] = R.useState(false);
        const [revealed, setRevealed] = R.useState(false), [confirmation, setConfirmation] = R.useState(null);
        const [busy, setBusy] = R.useState(false), [error, setError] = R.useState(""), [notice, setNotice] = R.useState("");
        const [copied, setCopied] = R.useState({});
        const copyTimers = R.useRef({});
        const dialog = R.useRef(null), alive = R.useRef(true), pending = R.useRef(false);
        const row = rows.find(r => r.channel_id === selected);
        const contactSaved = !!row && keyText === row.public_encaps && signatureText === (row.public_signature || "");
        const contact = id => { try { return {id, userId: rows.find(r => r.channel_id === id)?.user_id || plugin.getDirectPartner(id).userId}; } catch { return null; } };
        const selectedContact = contact(selected), profile = selectedContact && plugin.getPartnerProfile(selectedContact.userId);
        const channelIds = [...new Set([...rows.map(r => r.channel_id), selected].filter(Boolean))];
        R.useEffect(() => {
            dialog.current.showModal(); const close = () => dialog.current?.close(); plugin.dialogs.add(close);
            const unbind = dismissOnBackdrop(dialog.current, close);
            return () => {
                alive.current = false;
                for (const timer of Object.values(copyTimers.current)) clearTimeout(timer);
                plugin.dialogs.delete(close);
                unbind();
            };
        }, []);
        R.useEffect(() => { setKeyText(row?.public_encaps || ""); setSignatureText(row?.public_signature || ""); setError(""); setNotice(""); }, [selected, row?.public_encaps, row?.public_signature]);
        R.useEffect(() => {
            if (tab !== "keys") return;
            let current = true;
            plugin.generateKeys(level)
                .then(keys => { if (current) setKemKeys(keys); })
                .catch(e => { if (current) setError(e.message); });
            return () => { current = false; };
        }, [level]);
        R.useEffect(() => {
            if (tab !== "keys") return;
            let current = true;
            plugin.generateSignatureKeys(signatureLevel)
                .then(keys => { if (current) setSignatureKeys(keys); })
                .catch(e => { if (current) setError(e.message); });
            return () => { current = false; };
        }, [signatureLevel]);
        const contactKem = R.useMemo(() => keyMode(keyText, text => parameters(PQC.createPublicKey(text).asymmetricKeyType).label), [keyText]);
        const contactDsa = R.useMemo(() => keyMode(signatureText, text => DSA.parameters(PQC.readSignatureKey(text).scheme).label), [signatureText]);
        async function run(task) {
            if (pending.current || !alive.current || !plugin.running) return;
            pending.current = true; setBusy(true); setError(""); setNotice("");
            try { await task(); } catch (e) { if (alive.current) setError(e.message); }
            finally { pending.current = false; if (alive.current) setBusy(false); }
        }
        function copyButton(key, getValue, {className = "", fingerprintIcon = false, ...props} = {}) {
            const id = `${ownKeys?.scheme}:${ownSignature?.scheme}:${key}`;
            const icon = copied[id] ? h(Icon, {name: "check"}) : fingerprintIcon
                ? h("span", {className: "qc-fingerprint-icons", "aria-hidden": true}, h(Icon, {name: "fingerprint"}), h(Icon, {name: "copy"}))
                : h(Icon, {name: "copy"});
            return button(h(R.Fragment, null, icon, fingerprintIcon ? "Fingerprint" : "Copy"), () => run(async () => {
                await navigator.clipboard.writeText(getValue());
                if (!alive.current) return;
                clearTimeout(copyTimers.current[id]);
                setCopied(current => ({...current, [id]: true}));
                copyTimers.current[id] = setTimeout(() => {
                    delete copyTimers.current[id];
                    setCopied(current => ({...current, [id]: false}));
                }, 1000);
            }), {className: fingerprintIcon ? "qc-fingerprint" : `qc-quiet qc-copy-key ${className}`, ...props});
        }
        const copyFingerprint = (key, getValue, disabled) => copyButton(key, getValue, {
            fingerprintIcon: true, disabled: busy || disabled,
            title: "Copy SHA3-256(public_encaps || public_signature)"
        });
        return h("dialog", {ref: dialog, className: "qcord-dialog qc-contacts-dialog", "aria-label": tab === "keys" ? "Your keys" : "Contacts", onClose},
            h("div", {className: "qc-panel qc-contacts"},
                h("header", {className: "qc-contact-header"}, h("h3", {className: "qc-panel-title"}, h(Icon, {name: tab === "keys" ? "keys" : "contacts"}), tab === "keys" ? "Your keys" : "Contacts"),
                    button("Go Back", () => dialog.current.close(), {className: "qc-quiet", title: "Return to the main Qcord panel"})),
                tab === "contacts" ? h("div", {className: "qc-contact-layout"},
                    h("aside", {className: "qc-contact-sidebar"}, h("div", {className: "qc-contact-search"}, h(Icon, {name: "search"}), h("input", {type: "search", "aria-label": "Search contact", value: query, onChange: e => setQuery(e.target.value), placeholder: "Search contact"})),
                        button("Current DM", () => run(async () => { const id = plugin.currentChannel(); plugin.getDirectPartner(id); setSelected(id); setQuery(""); }), {className: "qc-quiet"}),
                        h("div", {className: "qc-contact-list"}, channelIds.map(contact).filter(Boolean).filter(c => { const u = plugin.getPartnerProfile(c.userId); return `${u.displayName} ${u.username}`.toLowerCase().includes(query.toLowerCase()); }).map(c => {
                            const u = plugin.getPartnerProfile(c.userId);
                            return button(h(R.Fragment, null, h(Avatar, {profile: u}), h("span", null, h("strong", null, u.displayName), h("small", null, u.username))), () => { setSelected(c.id); }, {key: c.id, className: "qc-contact-card", "aria-pressed": selected === c.id});
                        }))),
                    h("section", {className: "qc-contact-detail"}, profile ? h(R.Fragment, null,
                        h("div", {className: "qc-person"},
                            h("div", {className: "qc-person-identity"}, h(Avatar, {profile}), h("div", null, h("h3", null, profile.displayName), p(profile.username))),
                            h("div", {className: "qc-row qc-key-pair-actions"},
                                copyFingerprint(`contact:${selected}`, () => fingerprint(PQC.createPublicKey(row.public_encaps).bytes, row.public_signature), !contactSaved || !row?.public_signature),
                                button(saveLabel(contactSaved ? "Saved" : "Save"), () => run(async () => {
                                    const publicKey = PQC.createPublicKey(keyText);
                                    plugin.saveRecipients(selected, [{user_id: selectedContact.userId, public_encaps: raw(publicKey), public_signature: signatureText}], publicKey.asymmetricKeyType);
                                    setRows(plugin.getSavedPartners()); setKeyText(raw(publicKey)); onChanged(); setNotice("Recipient key saved.");
                                }), {className: "qc-primary", disabled: busy || !keyText.trim() || contactSaved}))),
                        h("div", {className: "qc-public-keys"}, h("div", {className: "qc-key-field"}, field("Recipient encapsulation key", h("textarea", {rows: 5, value: keyText, disabled: busy, "aria-describedby": "qc-contact-kem-mode", placeholder: "Paste their ML-KEM public key or copied public-key bundle", onChange: e => {
                            const value = e.target.value;
                            try {
                                const bundle = JSON.parse(value);
                                if (typeof bundle.public_encaps === "string" && typeof bundle.public_signature === "string") {
                                    setKeyText(bundle.public_encaps); setSignatureText(bundle.public_signature); return;
                                }
                            } catch { /* Raw Base64 keys are also accepted. */ }
                            setKeyText(value);
                        }})), h("small", {id: "qc-contact-kem-mode", className: "qc-muted"}, contactKem)),
                        h("div", {className: "qc-key-field"}, field("Public signature key", h("textarea", {rows: 3, value: signatureText, disabled: busy, "aria-describedby": "qc-contact-dsa-mode", placeholder: "Paste their ML-DSA public signature key (optional)", onChange: e => setSignatureText(e.target.value)})),
                            h("small", {id: "qc-contact-dsa-mode", className: "qc-muted"}, contactDsa))),
                        h("div", {className: "qc-row qc-contact-actions"},
                        row && button(clearLabel("Clear"), () => { plugin.removePartner(selected, row.key_algorithm); setRows(plugin.getSavedPartners()); setKeyText(""); onChanged(); }, {className: "qc-danger qc-clear-contact", disabled: busy}),
                        button("Select", () => { onSelect(selected); dialog.current.close(); }, {disabled: busy || !row, className: "qc-action"}))) : p("Open a one-to-one DM to save a recipient."))) :
                h("section", {className: "qc-my-keys"},
                    h("div", {className: "qc-public-keys qc-key-toolbar"},
                        h("div", {className: "qc-key-mode"}, button(keyParams.label, () => {
                            setRevealed(false); setError(""); setNotice(""); setLevel(current => nextMode(kemSchemes, current));
                        }, {className: "qc-action", "aria-label": "Cycle KEM security level", title: "Cycle ML-KEM modes", disabled: busy || Boolean(confirmation)})),
                        h("div", {className: "qc-key-mode"}, button(sigParams.label, () => {
                            setSignatureRevealed(false); setError(""); setNotice(""); setSignatureLevel(current => nextMode(DSA.schemes, current));
                        }, {className: "qc-action", "aria-label": "Cycle signature security level", title: "Cycle ML-DSA modes", disabled: busy}))),
                    h("div", {className: "qc-public-keys"},
                    h("div", {className: "qc-key-field"},
                        h("div", {className: "qc-label-row"}, h("h3", null, "Public encapsulation key"), copyButton("ek", () => raw(ownKeys.publicKey), {disabled: !ownKeys || busy})),
                        h("textarea", {"aria-label": "Public encapsulation key", readOnly: true, rows: 3, value: ownKeys ? raw(ownKeys.publicKey) : "Generating key…"})),
                    h("div", {className: "qc-key-field"},
                        h("div", {className: "qc-label-row"}, h("h3", null, "Public signature key"), copyButton("pk", () => ownSignature.public_signature, {disabled: !ownSignature || busy})),
                        h("textarea", {"aria-label": "Public signature key", readOnly: true, rows: 3, value: ownSignature?.public_signature || "Generating signature key…"}))),
                    !confirmation && h("div", {className: "qc-row qc-key-pair-actions"},
                        copyFingerprint("own", () => fingerprint(ownKeys.publicKey.bytes, ownSignature.public_signature), !ownKeys || !ownSignature),
                        button(saveLabel(), () => run(async () => {
                            await plugin.applyKeyModes(level, signatureLevel);
                            if (signatureLevel !== activeDsa) onSignatureModeChanged();
                            if (!alive.current) return;
                            setRevealed(false); setSignatureRevealed(false); setNotice("Key modes saved.");
                        }), {className: "qc-primary", disabled: busy || !ownKeys || !ownSignature || (level === activeKem && signatureLevel === activeDsa)})),
                    h("div", {className: "qc-public-keys qc-private-keys"},
                    h("div", {className: "qc-key-field"},
                        h("div", {className: "qc-label-row"}, h("h3", null, "Private decapsulation key"), h("div", {className: "qc-key-actions"},
                            copyButton("dk", () => raw(ownKeys.privateKey), {className: "qc-private-copy", style: {visibility: revealed ? "visible" : "hidden"}, "aria-label": "Copy private key", title: "Copy private key", disabled: !revealed || !ownKeys || busy}),
                            button(revealed ? "Hide" : "Reveal", () => setRevealed(!revealed), {className: "qc-quiet qc-reveal", disabled: !ownKeys, "aria-label": revealed ? "Hide private key" : "Reveal private key", "aria-expanded": revealed}))),
                        h("div", {className: "qc-private-key", "data-revealed": revealed, onClick: () => ownKeys && setRevealed(true)},
                            h("textarea", {"aria-label": "Private decapsulation key", "aria-hidden": !revealed, tabIndex: revealed ? 0 : -1, readOnly: true, rows: 3, value: ownKeys ? raw(ownKeys.privateKey) : "", onCopy: e => { if (!revealed) e.preventDefault(); }}))),
                    h("div", {className: "qc-key-field"},
                        h("div", {className: "qc-label-row"}, h("h3", null, "Private signature key"), h("div", {className: "qc-key-actions"},
                            copyButton("sk", () => ownSignature.private_signature, {className: "qc-signature-copy", style: {visibility: signatureRevealed ? "visible" : "hidden"}, "aria-label": "Copy private signature key", disabled: !signatureRevealed || !ownSignature || busy}),
                            button(signatureRevealed ? "Hide" : "Reveal", () => setSignatureRevealed(!signatureRevealed), {className: "qc-quiet qc-reveal", disabled: !ownSignature, "aria-label": signatureRevealed ? "Hide private signature key" : "Reveal private signature key", "aria-expanded": signatureRevealed}))),
                        h("div", {className: "qc-private-key", "data-revealed": signatureRevealed, onClick: () => ownSignature && setSignatureRevealed(true)},
                            h("textarea", {"aria-label": "Private signature key", "aria-hidden": !signatureRevealed, tabIndex: signatureRevealed ? 0 : -1, readOnly: true, rows: 3, value: ownSignature?.private_signature || "", onCopy: e => { if (!signatureRevealed) e.preventDefault(); }})))),
                    h("details", {className: "qc-keygen"},
                        h("summary", null, h(Icon, {name: "chevron"}), "How KeyGen makes these keys"),
                        h("section", null, h("h3", null, `${keyParams.label} · Encapsulation and decapsulation`),
                            h("small", null, `NIST category ${keyParams.category}`),
                            h("ol", null,
                                h("li", null, p("Draw d and z. The browser’s secure random generator supplies 32 bytes for each. d builds the key pair. z stays in the private key for decapsulation fallback.")),
                                h("li", null, p("Append the matrix dimension k to d and hash the result. Split the 64-byte output into two 32-byte seeds, ρ and σ."),
                                    formula(`(ρ, σ) = SHA3-512(d ∥ Byte(${keyParams.k}))`),
                                    p(`Byte(${keyParams.k}) is one byte, 0x0${keyParams.k}. The symbol ∥ means append.`)),
                                h("li", null, p("Build A from ρ. Sample the secret vector s and noise vector e from σ. Compute t = As + e. The public key packs t̂, the NTT form of t, followed by ρ. The private key keeps the secret needed to recover K.")))),
                        h("section", null, h("h3", null, `${sigParams.label} · Signing and verification`),
                            h("small", null, `NIST category ${sigParams.category}`),
                            h("ol", null,
                                h("li", null, p("Draw a fresh 32-byte random seed ξ (xi). Append the row and column counts k and ℓ as one byte each, then expand with SHAKE256."),
                                    formula(`(ρ, ρ′, K) = SHAKE256(ξ ∥ Byte(${sigParams.k}) ∥ Byte(${sigParams.l}), 128 bytes)`)),
                                h("li", null, p("Build A from ρ and sample the small secret vectors s₁ and s₂ from ρ′. Compute t and split each coefficient into a high part t₁ and a low part t₀."),
                                    formula("t = As₁ + s₂ = t₁ · 2ᵈ + t₀"), p("Here d = 13 is the number of low bits.")),
                                h("li", null, p("Share ρ and t₁ as the verification key. The private signing key keeps s₁, s₂ and t₀, along with ρ, a secret seed K for signing, and the public key hash tr."))))),
                    h("div", {className: "qc-reset-area qc-key-footer"}, confirmation === "reset" ? h("div", {className: "qc-reset-confirm", role: "alertdialog", "aria-label": "Confirm config reset"},
                        h("strong", null, "Reset keys and clear config?"), p("This removes your current key, contacts, and saved message keys. Old messages need your old backup. A new public key will be generated."),
                        h("div", {className: "qc-row"}, button("Cancel", () => setConfirmation(null), {disabled: busy}), button(clearLabel("Reset keys"), () => run(() => plugin.clearConfig()), {className: "qc-danger", disabled: busy}))) :
                        confirmation === "rekey" ? h("div", {className: "qc-reset-confirm", role: "alertdialog", "aria-label": "Confirm ML-KEM rekeying"},
                            h("strong", null, `Replace your ${keyParams.label} key pair?`),
                            p("Older incoming messages encrypted to this key will need a backup of the old private key. Share the new public key and verify its fingerprint with your contacts before they send again."),
                            h("div", {className: "qc-row"},
                                button("Cancel", () => setConfirmation(null), {disabled: busy}),
                                button("Replace ML-KEM key", () => run(async () => {
                                    const keys = await plugin.rekeyKem(level);
                                    if (!alive.current) return;
                                    setKemKeys(keys); setRevealed(false); setConfirmation(null);
                                    setNotice("New public key ready to share.");
                                }), {className: "qc-danger", disabled: busy}))) :
                            h(R.Fragment, null,
                                button("Rekey ML-KEM", () => { setRevealed(false); setConfirmation("rekey"); }, {className: "qc-action", disabled: !ownKeys || busy}),
                                button(clearLabel("Clear config"), () => setConfirmation("reset"), {className: "qc-danger", disabled: busy})))),
                (error || notice || busy) && h("div", {className: "qc-feedback"}, h("div", {role: "alert", className: "qc-error"}, error), h("div", {role: "status"}, busy ? "Working…" : notice))));
    };
};
