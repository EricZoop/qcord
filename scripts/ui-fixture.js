import React from "react";
import {createRoot} from "react-dom/client";
import {Buffer} from "buffer";
import Qcord from "../src/plugin.js";
import {PQC} from "../src/pqc.js";
import packet from "../src/packet.js";
import DSA from "../src/mldsa.js";
import message from "../src/message.js";
import {installFilePreview} from "./preview-files.js";

globalThis.Buffer = Buffer;
const data = {};
const state = {channel: "100", staged: [], sent: [], notices: [], downloads: [], markdownThrows: false, encapsulations: 0};
const downloads = new Map(), messageAuthors = new Map();
// A small stand-in for Discord's renderer: tests verify delegation and safe React text.
const markdown = {reactParserFor() {}, parse: text => {
    if (state.markdownThrows) throw new Error("Mock renderer failed");
    return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, i) => part.startsWith("**") ? React.createElement("strong", {key: i}, part.slice(2, -2)) : part.startsWith("`") ? React.createElement("code", {key: i}, part.slice(1, -1)) : part);
}};
const uploads = new Map();
const actions = {sendMessage: async (id, message) => {
    state.sent.push({id,message}); uploads.delete(id); return {shouldClear:true};
}, editMessage() {}};
const patches=[];
const channels = {"100":{type:1,recipients:["2"]},"200":{type:1,recipients:["3"]}};
const users = {
    "2": {globalName: "James Bond", username: "double_0_seven", photo: "/demo/james.png", kem: "ml-kem-768", dsa: "ml-dsa-65"},
    "3": {globalName: "Le Chiffre", username: "the-cipher", photo: "/demo/le_chiffre.png", kem: "ml-kem-1024", dsa: "ml-dsa-87"}
};
globalThis.BdApi = {
    React, ReactDOM: {createRoot},
    Data: {load: (_,key) => structuredClone(data[key]),save: (_,key,value) => {data[key]=structuredClone(value);},delete: (_,key) => {delete data[key];}},
    DOM: {addStyle: (_,text) => {const el=document.createElement("style");el.textContent=text;document.head.append(el);},removeStyle(){}},
    Webpack: {
        getByKeys: key => key==="parse"?markdown:key==="markup"?{markup:"discord-markup-fixture"}:key==="sendMessage"?actions:
            key==="clearAll"?{remove:(id,uploadId)=>uploads.set(id,(uploads.get(id)||[]).filter(upload=>upload.id!==uploadId))}:
            key==="addFiles"?{addFiles: async value=>{
                state.staged.push(value);
                uploads.set(value.channelId,[...(uploads.get(value.channelId)||[]),...value.files.map(item=>({id:Symbol(),item}))]);
            }}:null,
        getStore: name => ({SelectedChannelStore:{getChannelId:()=>state.channel},ChannelStore:{getChannel:id=>channels[id]},MessageStore:{getMessage:(_,id)=>({author:{id:messageAuthors.get(id)}})},UserStore:{getCurrentUser:()=>({id:"1"}),getUser:id=>users[id]},UploadAttachmentStore:{getUploads:id=>uploads.get(id)||[]}})[name]
    },
    UI: {showToast:text=>state.notices.push(text),showConfirmationModal:(_,__,options)=>options.onConfirm?.()},
    Logger: {warn:()=>{}}
};
BdApi.Patcher={instead:(_,object,key,callback)=>{const original=object[key];object[key]=function(...args){return callback(this,args,original);};const undo=()=>{object[key]=original;};patches.push(undo);return undo;},unpatchAll:()=>{for(const undo of patches.splice(0).reverse())undo();}};
BdApi.Net = {fetch: async (url, options) => {
    state.downloads.push({url, options});
    const item=downloads.get(url);
    if (!item) return {ok:false};
    if (item.wait) await item.wait;
    const bytes = typeof item.wire === "string" ? new TextEncoder().encode(item.wire) : Uint8Array.from(item.wire);
    return {ok:true, headers:{get:()=>String(item.size ?? bytes.length)}, arrayBuffer:async()=>bytes.buffer};
}};
const plugin=new Qcord();
const getPartnerProfile = plugin.getPartnerProfile.bind(plugin);
plugin.getPartnerProfile = id => ({...getPartnerProfile(id), avatar: users[id]?.photo ?? null});
plugin.start();
const prepare=plugin.prepareEncapsulation.bind(plugin);
plugin.prepareEncapsulation=(...args)=>{state.encapsulations++;return prepare(...args);};
const chat=document.createElement("div");chat.id="qcord-test-chat";document.body.append(chat);
const composer=document.createElement("div");composer.className="channelTextArea_fixture";
const editor=document.createElement("div");editor.contentEditable="true";editor.setAttribute("role","textbox");editor.setAttribute("aria-label","Discord draft");
const controls=document.createElement("div");controls.className="buttons_fixture";composer.append(editor,controls);document.body.append(composer);plugin.mountButtons();
editor.addEventListener("keydown",async event=>{if(event.key==="Enter"&&!event.shiftKey){event.preventDefault();const result=await actions.sendMessage(state.channel,{content:editor.innerText});if(result.shouldClear)editor.replaceChildren();}});
const observer=new MutationObserver(records=>{for(const record of records)plugin.observer(record);});observer.observe(document.body,{childList:true,subtree:true,attributes:true,attributeFilter:["class","title","aria-label","href"]});
function addAttachment(wire, {id="1",channel="100",url,delay=false,size,authorId}={}) {
    url ||= `https://cdn.discordapp.com/attachments/${channel}/${id}/message.qcord?ex=fixture`;
    if (!authorId) {
        const recipientId = channels[channel]?.recipients[0] || "2";
        try { const {packet: file}=packet.parse(typeof wire === "string" ? wire : Uint8Array.from(wire)), scheme=DSA.schemeOf(file.signature_sigma), own=data.dsa_set[scheme]?.public_signature;
            authorId = own && PQC.verify(DSA.encodeSignature(file.signature_sigma,scheme),packet.signaturePayload(file),own,scheme) ? "1" : recipientId;
        } catch { authorId=recipientId; }
    }
    messageAuthors.set(id,authorId);
    const item={wire,size};
    if(delay)item.wait=new Promise(resolve=>{item.release=resolve;});
    downloads.set(url,item);
    const message=document.createElement("li");message.id=`chat-messages-${channel}-${id}`;
    const contents=document.createElement("div");contents.className="contents_fixture";
    const heading=document.createElement("h3");heading.className="header_fixture";heading.textContent=`${users[authorId]?.globalName || "You"}  4:44 PM`;
    const slot=document.createElement("div");slot.id=`message-content-${id}`;slot.className="messageContent_fixture";contents.append(heading,slot);message.append(contents);
    const accessories=document.createElement("div");accessories.className="accessories_fixture";message.append(accessories);
    const card=document.createElement("div");card.className="mosaicItem_fixture";
    const link=document.createElement("a");link.href=url;link.textContent="message.qcord";
    card.append(link);accessories.append(card);chat.append(message);
    return url;
}
const demoContacts = {};
const base64 = bytes => Buffer.from(bytes).toString("base64");
function saveDemoContact(channel) {
    const {user, publicKeys} = demoContacts[channel];
    plugin.saveRecipients(channel, [publicKeys], user.kem);
}
for (const [channel, {recipients: [userId]}] of Object.entries(channels)) {
    const user = users[userId];
    const kemKeys = await PQC.generateKeyPair(user.kem);
    const signatureKeys = await PQC.generateSignatureKeys(user.dsa);
    const publicKeys = {user_id: userId, public_encaps: base64(kemKeys.publicKey.bytes), public_signature: base64(signatureKeys.publicKey)};
    demoContacts[channel] = {user, publicKeys, kemKeys, signatureKeys};
    saveDemoContact(channel);
}
window.qcordTest={plugin,state,actions,data,addAttachment,releaseDownload:url=>downloads.get(url)?.release?.(),incomingWire:async (text, channel = state.channel)=>{
    const {user, signatureKeys} = demoContacts[channel];
    const keys=await plugin.generateKeys();
    const result=await PQC.encapsulate(keys.publicKey);
    try {
        const file = packet.fromCiphertext(result.ciphertext, keys.scheme);
        file.encrypted_message = message.seal(text, result.sharedKey, file);
        const signature = PQC.sign(packet.signaturePayload(file), base64(signatureKeys.privateKey), user.dsa);
        file.signature_sigma = DSA.decodeSignature(signature, user.dsa);
        return packet.stringify(file);
    }
    finally {result.sharedKey.fill(0);result.m.fill(0);}
},useRecipientIdentity:()=>{
    plugin.attachments.clear();
    const {user, publicKeys, kemKeys} = demoContacts[state.channel];
    data.kem_set[user.kem].public_encaps = publicKeys.public_encaps;
    data.kem_set[user.kem].private_decaps = base64(kemKeys.privateKey.bytes);
    data.recipients=[];plugin.keyPairs.clear();plugin.keyTasks.clear();plugin.session={};
}};
installFilePreview(plugin, data);
plugin.openComposer();

// Signature demos are local preview controls, outside the product UI.
const signatureDemos = document.createElement("nav");
signatureDemos.className = "qcord-signature-demos";
signatureDemos.setAttribute("aria-label", "Signature demos");
let demoIndex = 50000;
async function signatureDemo(failed = false) {
    const channel = state.channel;
    const {user} = demoContacts[channel];
    plugin.composerDialog?.close();
    saveDemoContact(channel);
    plugin.setAutomatic("decrypt", true); plugin.setAutomatic("verify", true);
    const file = JSON.parse(await window.qcordTest.incomingWire(failed ? "This signature was changed. Click the shield to inspect the mismatch." : `Signed by ${user.globalName}. Click the check to walk through verification.`, channel));
    if (failed) { const c = Buffer.from(file.signature_sigma.c_tilde, "base64"); c[0] ^= 1; file.signature_sigma.c_tilde = c.toString("base64"); }
    const id = String(demoIndex++), wire = packet.stringify(file);
    addAttachment(wire, {id, channel});
    return id;
}
window.qcordTest.signatureDemo = signatureDemo;
for (const [label, failed] of [["Verified message", false], ["Failed signature", true]]) {
    const button = document.createElement("button"); button.textContent = label;
    button.addEventListener("click", () => signatureDemo(failed)); signatureDemos.append(button);
}
document.body.append(signatureDemos);
