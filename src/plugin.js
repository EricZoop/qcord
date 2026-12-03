"use strict";

const Encapsulation = require("./messaging");
const config = require("./config");
const getSettingsPanel = require("./settings");
const createUI = require("./ui");
const BUTTON_SVG = require("./button.svg");
const PLUGIN_CSS = `@font-face { font-family: "Qcord Inter"; src: url("${require("./fonts/InterVariable.woff2")}") format("woff2"); font-style: normal; font-weight: 100 900; font-display: swap; }\n` + require("./styles.css");
const AttachmentDecoder = require("./attachments");
const dismissOnBackdrop = require("./dialog");
const {parameters} = require("./parameters");
const {NAME, ACTIVE_SCHEME, BUTTON_SELECTOR, MAX_PACKED_FILE_SIZE} = require("./constants");
const channelDraft = 0;
const composerSelector = '[class*="channelTextArea"]';
const editorSelector = '[role="textbox"][contenteditable="true"]';

const previewTypes = new Map([
    ["png", "image/png"], ["jpg", "image/jpeg"], ["jpeg", "image/jpeg"],
    ["gif", "image/gif"], ["webp", "image/webp"], ["avif", "image/avif"],
    ["mp4", "video/mp4"], ["webm", "video/webm"]
]);

function DecryptedMedia({name, bytes}) {
    const {createElement: h, useEffect, useRef, useState} = BdApi.React;
    const type = previewTypes.get(name.split(".").pop().toLowerCase());
    const [url, setUrl] = useState(null), [failed, setFailed] = useState(false);
    const viewer = useRef(null);
    useEffect(() => {
        const preview = URL.createObjectURL(new Blob([bytes], {type: type || "application/octet-stream"}));
        setUrl(preview);
        return () => URL.revokeObjectURL(preview);
    }, [bytes, type]);
    if (!url) return null;
    if (!type || failed) {
        const {Icon} = createUI(BdApi.React);
        return h("div", {className: "qcord-media qcord-media-file"}, h("span", null, name),
            h("a", {className: "qcord-media-download", href: url, title: `Download ${name}`,
                download: name.replace(/[\\/:*?"<>|\x00-\x1f]/g, "_")},
            h(Icon, {name: "download"}), "Download file"));
    }
    if (type.startsWith("video/")) return h("div", {className: "qcord-media"},
        h("video", {src: url, controls: true, controlsList: "nodownload", playsInline: true, preload: "metadata",
            "aria-label": name, onError: () => setFailed(true)}));

    return h("div", {className: "qcord-media"},
        h("button", {className: "qcord-image-trigger", type: "button", "aria-label": `Expand ${name}`,
            onClick: () => viewer.current.showModal()},
        h("img", {src: url, alt: name, loading: "lazy", onError: () => setFailed(true)})),
        h("dialog", {ref: viewer, className: "qcord-image-viewer", "aria-label": name, tabIndex: -1,
            onClick: event => { if (event.target === viewer.current) viewer.current.close(); }},
        h("img", {src: url, alt: name})));
}

module.exports = class Qcord extends Encapsulation {
    start() {
        config.initialize();
        this.panels = new Set();
        this.dialogs = new Set();
        this.resets = new Set();
        this.modeListeners = new Set();
        this.pendingSends = new Map();
        this.outgoingEpoch = {};
        this.autoVerify = config.load("auto_verify") === true;
        this.autoEncrypt = config.load("auto_encrypt") === true;
        this.autoDecrypt = config.load("auto_decrypt") !== false;
        this.saveReceipts = config.load("save_receipts") !== false;
        this.receiptIndexes = new Map();
        this.receiptRevision = config.receiptsRevision;
        this.keyPairs = new Map();
        this.keyTasks = new Map();
        this.session = {};
        this.frame = null;
        this.scheme = ACTIVE_SCHEME;
        parameters(this.scheme);
        this.markdown = BdApi.Webpack.getByKeys("parse", "reactParserFor");
        this.markupClass = BdApi.Webpack.getByKeys("markup")?.markup || "";
        this.attachments = new AttachmentDecoder(this);
        this.running = true;
        this.installSendHook();
        BdApi.DOM.addStyle(NAME, PLUGIN_CSS);
        this.mountButtons();
        this.attachments.scan();
        BdApi.UI.showToast("Qcord ready. Inspect a recipient key to begin.", {type: "success"});
    }

    currentChannel() { return BdApi.Webpack.getStore?.("SelectedChannelStore")?.getChannelId(); }

    installSendHook() {
        const actions = BdApi.Webpack.getByKeys("sendMessage", "editMessage");
        this.uploadStore = BdApi.Webpack.getStore?.("UploadAttachmentStore");
        this.uploadManager = BdApi.Webpack.getByKeys("clearAll", "addFile", "remove");
        this.encryptedUploads = new WeakSet();
        this.sendHookReady = false;
        try { if (typeof actions?.sendMessage === "function" && typeof this.uploadStore?.getUploads === "function" && BdApi.Patcher?.instead) {
            const unpatch = BdApi.Patcher.instead(NAME, actions, "sendMessage", (context, args, original) => {
                if (!this.running || !this.autoEncrypt) return original.apply(context, args);
                if (typeof args[1]?.content !== "string") return this.blockSend("Qcord could not recognize this message. Your draft was kept.");
                try {
                    const [channelId, {content}] = args;
                    if (this.pendingSends.has(channelId)) return this.blockSend("Qcord is already preparing this attachment.");
                    const uploads = this.composerUploads(channelId);
                    const raw = uploads.filter(upload => !this.encryptedUploads.has(upload.item?.file));
                    if (uploads.length && !raw.length && !content.trim()) {
                        args[1] = {...args[1], content: ""};
                        return original.apply(context, args);
                    }
                    if (content.length || raw.length) return this.prepareAutomaticMessage(channelId, content, uploads, raw);
                    return original.apply(context, args); // Send the reviewed .qcord attachment.
                } catch (error) { return this.blockSend(error.message); }
            });
            this.sendHookReady = typeof unpatch === "function";
            // Discord can route attachment sends through its uploader before calling sendMessage.
            if (this.sendHookReady && this.uploadStore?.getUploads) {
                this.onComposerSend = event => this.interceptComposerSend(event);
                document.addEventListener?.("keydown", this.onComposerSend, true);
                document.addEventListener?.("click", this.onComposerSend, true);
            }
        } } catch (error) { BdApi.Logger.warn(NAME, "Could not install Qcord's automatic encryption hook.", error); }
        if (!this.sendHookReady && this.autoEncrypt) {
            this.autoEncrypt = false; config.save("auto_encrypt", false);
            BdApi.UI.showToast("Qcord could not install automatic encryption. Auto-encrypt is off.", {type: "error"});
        }
    }

    composerUploads(channelId) {
        if (!this.uploadStore?.getUploads) return [];
        const uploads = this.uploadStore.getUploads(channelId, channelDraft) ?? [];
        if (!Array.isArray(uploads)) throw new Error("Qcord could not read this composer’s attachments.");
        return [...uploads];
    }

    interceptComposerSend(event) {
        if (!this.running || !this.autoEncrypt || !(event.target instanceof Element)) return;
        const keyboard = event.type === "keydown";
        if (keyboard ? event.key !== "Enter" || event.shiftKey || event.isComposing || !event.target.closest(editorSelector)
            : !event.target.closest('button[class*="sendButton_"], button[aria-label="Send Message" i], button[type="submit"]')) return;
        const editor = event.target.closest(composerSelector)?.querySelector(editorSelector);
        if (!editor) return;
        const readText = () => editor.textContent ? editor.innerText : "";
        const channelId = this.currentChannel();
        let uploads, raw;
        try {
            uploads = this.composerUploads(channelId);
            raw = uploads.filter(upload => !this.encryptedUploads.has(upload.item?.file));
            if (!raw.length && !this.pendingSends.has(channelId) && (!uploads.length || !readText().trim())) return;
        } catch (error) {
            event.preventDefault();
            event.stopImmediatePropagation();
            this.blockSend(error.message);
            return;
        }
        event.preventDefault();
        event.stopImmediatePropagation();
        const text = readText();
        void this.prepareAutomaticMessage(channelId, text, uploads, raw, () => editor.isConnected && readText() === text)
            .then(result => {
                if (!result.shouldClear || !text || !editor.isConnected || readText() !== text) return;
                editor.focus();
                const range = document.createRange();
                range.selectNodeContents(editor);
                const selection = window.getSelection();
                selection.removeAllRanges();
                selection.addRange(range);
                document.execCommand("delete");
            });
    }

    blockSend(reason) {
        BdApi.UI.showToast(reason, {type: "error"});
        return Promise.resolve({shouldClear: false, shouldRefocus: true});
    }

    setAutomatic(mode, enabled) {
        if (!this.running || this.resetting) throw new Error("Wait until Qcord is ready.");
        if (!["encrypt", "decrypt", "verify"].includes(mode)) throw new Error("Unknown automatic mode.");
        if (mode === "encrypt" && enabled && !this.sendHookReady) throw new Error("Automatic encryption is unavailable in this Discord build.");
        config.save(`auto_${mode}`, Boolean(enabled));
        if (mode === "encrypt") { this.autoEncrypt = Boolean(enabled); this.outgoingEpoch = {}; }
        else if (mode === "verify") { this.autoVerify = Boolean(enabled); this.attachments.clear(); }
        else { this.autoDecrypt = Boolean(enabled); this.attachments.clear(); }
        this.mountButtons(); this.attachments.scan();
        for (const notify of this.modeListeners) notify();
    }

    setSaveReceipts(enabled) {
        if (!this.running || this.resetting) throw new Error("Wait until Qcord is ready.");
        config.save("save_receipts", Boolean(enabled));
        this.saveReceipts = Boolean(enabled);
        for (const notify of this.modeListeners) notify();
    }

    async prepareAutomaticMessage(channelId, text, uploads = [], raw = [], editorUnchanged = () => true) {
        if (this.pendingSends.has(channelId)) return this.blockSend("Qcord is already preparing this attachment.");
        const session = this.session, epoch = this.outgoingEpoch;
        this.pendingSends.set(channelId, true);
        let draft;
        try {
            const files = raw.map(upload => upload.item?.file);
            if (raw.length && (typeof this.uploadManager?.remove !== "function" ||
                raw.some((upload, index) => upload.id == null || typeof files[index]?.arrayBuffer !== "function")))
                throw new Error("Qcord could not read or replace these attachments. Your draft was kept.");
            if (files.reduce((sum, file) => sum + file.size, 0) >= MAX_PACKED_FILE_SIZE)
                throw new Error("Choose files totaling less than 20 MB to leave room for encryption.");
            const media = await Promise.all(files.map(async file => ({name: file.name, bytes: new Uint8Array(await file.arrayBuffer())})));
            const stillAllowed = stagedFile => {
                if (!this.running || !this.autoEncrypt || this.session !== session || this.outgoingEpoch !== epoch || !editorUnchanged()) return false;
                const current = this.composerUploads(channelId).filter(upload => !stagedFile || upload.item?.file !== stagedFile);
                return current.length === uploads.length && current.every((upload, index) =>
                    upload.id === uploads[index].id && upload.item?.file === uploads[index].item?.file);
            };
            if (!stillAllowed()) throw new Error("The composer changed. Your draft was kept.");
            draft = await this.prepareEncapsulation(channelId, undefined, text, {media});
            await this.stageDraft(draft, stillAllowed, raw);
            return {shouldClear: true, shouldRefocus: true};
        } catch (error) { return this.blockSend(error.message); }
        finally { require("./mlkem").wipe(draft); this.pendingSends.delete(channelId); }
    }

    messageContent(text, channelId) {
        try {
            if (this.markdown) return this.markdown.parse(text, true, {allowLinks: true, channelId});
        } catch (error) { BdApi.Logger.warn(NAME, "Discord Markdown rendering failed; displaying plain text.", error); }
        // React renders this string as text, never HTML.
        return text;
    }

    openedContent(result, channelId) {
        const {createElement: h, Fragment} = BdApi.React;
        return h(Fragment, null, this.messageContent(result.text, channelId),
            result.media?.map(({name, bytes}, index) => h(DecryptedMedia, {key: index, name, bytes})));
    }

    async stageDraft(draft, stillAllowed = () => true, replace = []) {
        if (!this.running) throw new Error("Enable Qcord first.");
        if (this.currentChannel() !== draft.channelId) throw new Error("Open the selected recipient's DM before attaching.");
        const attachments = BdApi.Webpack.getByKeys("addFiles");
        if (typeof attachments?.addFiles !== "function") throw new Error("Qcord could not find Discord's attachment staging.");
        const session = this.session;
        await this.saveDraft(draft);
        this.checkSession(session);
        if (!stillAllowed()) throw new Error("Automatic encryption was cancelled. Your draft was kept.");
        if (this.currentChannel() !== draft.channelId) throw new Error("Open the selected recipient's DM before attaching.");
        const file = new File([draft.attachment], `${draft.message_epoch}.qcord`, {type: "application/octet-stream"});
        this.encryptedUploads?.add(file);
        await attachments.addFiles({channelId: draft.channelId, draftType: channelDraft, showLargeMessageDialog: false,
            files: [{file, platform: 1, isThumbnail: false}]});
        if (replace.length) {
            const staged = this.composerUploads(draft.channelId).find(upload => upload.item?.file === file);
            if (!staged) throw new Error("Qcord could not stage the encrypted file. Your original attachments were kept.");
            if (!stillAllowed(file) || this.currentChannel() !== draft.channelId) {
                await this.uploadManager.remove(draft.channelId, staged.id, channelDraft);
                throw new Error("The composer changed. Your original attachments were kept.");
            }
            for (const upload of replace) await this.uploadManager.remove(draft.channelId, upload.id, channelDraft);
            if (this.composerUploads(draft.channelId).some(upload => replace.some(previous => previous.id === upload.id)))
                throw new Error("Qcord could not remove all original attachments. Review the composer before sending.");
        }
        BdApi.UI.showToast("Encrypted attachment ready. Press Send to share it.", {type: "success"});
    }

    mountButtons() {
        if (!this.running) return;
        for (const editor of document.querySelectorAll('[role="textbox"][contenteditable="true"]')) {
            const composer = editor.closest('[class*="channelTextArea"]');
            const controls = composer?.querySelector('[class*="buttons_"]');
            if (!controls) continue;
            if (composer.classList.contains("qcord-encrypt-enabled") !== this.autoEncrypt) composer.classList.toggle("qcord-encrypt-enabled", this.autoEncrypt);
            let button = composer.querySelector(BUTTON_SELECTOR);
            if (!button) {
                button = document.createElement("button");
                button.type = "button";
                button.className = "qcord-button";
                button.setAttribute("aria-haspopup", "dialog");
                button.innerHTML = BUTTON_SVG;
                button.addEventListener("mousedown", event => event.preventDefault());
                button.addEventListener("click", event => { event.preventDefault(); event.stopPropagation(); this.openComposer(); });
            }
            if (button.classList.contains("qcord-decrypt-enabled") !== this.autoDecrypt) button.classList.toggle("qcord-decrypt-enabled", this.autoDecrypt);
            const title = `Qcord · Auto-encrypt ${this.autoEncrypt ? "on" : "off"} · Auto-decrypt ${this.autoDecrypt ? "on" : "off"}`;
            if (button.title !== title) button.title = title;
            if (button.getAttribute("aria-label") !== title) button.setAttribute("aria-label", title);
            if (controls.firstElementChild !== button) controls.prepend(button);
        }
    }

    getSettingsPanel() { return getSettingsPanel(this); }

    dismissDialogs() { for (const close of [...this.dialogs].reverse()) close(); }

    openComposer() {
        if (this.composerDialog?.open) { this.composerDialog.focus(); return; }
        const dialog = document.createElement("dialog");
        dialog.className = "qcord-dialog";
        dialog.setAttribute("aria-label", "Qcord encapsulation");
        document.body.append(dialog);
        const root = BdApi.ReactDOM.createRoot(dialog);
        const close = () => dialog.close();
        this.dialogs.add(close);
        this.composerDialog = dialog;
        const unbind = dismissOnBackdrop(dialog, () => this.dismissDialogs());
        dialog.addEventListener("close", () => {
            unbind();
            root.unmount(); dialog.remove(); this.dialogs.delete(close);
            if (this.composerDialog === dialog) this.composerDialog = null;
        }, {once: true});
        root.render(getSettingsPanel(this, {onClose: close}));
        dialog.showModal();
    }

    openVerification(result, options = {}) {
        const dialog = document.createElement("dialog");
        dialog.className = "qcord-dialog";
        dialog.setAttribute("aria-label", "Qcord signature verification");
        document.body.append(dialog);
        const root = BdApi.ReactDOM.createRoot(dialog), close = () => dialog.close();
        this.dialogs.add(close);
        const unbind = dismissOnBackdrop(dialog, close);
        dialog.addEventListener("close", () => { unbind(); root.unmount(); dialog.remove(); this.dialogs.delete(close); }, {once: true});
        root.render(require("./verification")(this, result, {...options, onClose: close}));
        dialog.showModal();
    }

    observer(mutation) {
        const target = mutation?.target?.nodeType === 1 ? mutation.target : mutation?.target?.parentElement;
        if (target?.closest(".qcord-dialog, .qcord-decrypted, .qcord-button")) return;
        this.scheduleMount();
    }
    onSwitch() { this.attachments?.retry(); this.scheduleMount(); }
    scheduleMount() {
        if (!this.running || this.frame !== null) return;
        this.frame = requestAnimationFrame(() => { this.frame = null; this.mountButtons(); this.attachments?.scan(); });
    }

    stop() {
        this.running = false;
        this.session = null;
        this.attachments?.clear();
        for (const close of this.dialogs || []) close();
        for (const close of this.panels || []) close();
        this.panels?.clear();
        this.resets?.clear();
        this.modeListeners?.clear();
        for (const pair of this.keyPairs?.values() || []) pair.privateKey.bytes.fill(0);
        this.receiptIndexes?.clear();
        this.keyPairs?.clear();
        this.keyTasks?.clear();
        if (this.frame !== null && this.frame !== undefined) cancelAnimationFrame(this.frame);
        this.frame = null;
        BdApi.DOM.removeStyle(NAME);
        BdApi.Patcher?.unpatchAll(NAME);
        if (this.onComposerSend) {
            document.removeEventListener("keydown", this.onComposerSend, true);
            document.removeEventListener("click", this.onComposerSend, true);
        }
        for (const composer of document.querySelectorAll(".qcord-encrypt-enabled")) composer.classList.remove("qcord-encrypt-enabled");
        for (const button of document.querySelectorAll(BUTTON_SELECTOR)) button.remove();
    }
};
