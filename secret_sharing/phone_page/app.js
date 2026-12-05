"use strict";
// Phone page: send one share card (photo or pasted text) to the collector laptop.
// The laptop decodes the QR and checks the token; nothing secret is kept on the phone.

const $ = (id) => document.getElementById(id);
const form = $("form"), photo = $("photo"), preview = $("preview"), text = $("text");
const nameInput = $("name"), token = $("token"), send = $("send"), result = $("result");

// The collector can put the token in the link it shows (#t=...). Fill it in, then
// remove it from the address bar so it is not left in the browser history.
const fromLink = /(?:^|[#&])t=([^&]+)/.exec(location.hash);
if (fromLink) {
  token.value = decodeURIComponent(fromLink[1]);
  history.replaceState(null, "", location.pathname);
}

photo.addEventListener("change", () => {
  const file = photo.files[0];
  if (preview.src) URL.revokeObjectURL(preview.src);
  if (file) {
    preview.src = URL.createObjectURL(file);
    preview.hidden = false;
  } else {
    preview.removeAttribute("src");
    preview.hidden = true;
  }
});

// Card PNGs are small and go as they are. Big camera photos are scaled down first,
// which makes the upload over the hotspot much faster.
async function shrink(file) {
  if (file.size <= 1.5 * 1024 * 1024 || !window.createImageBitmap) return file;
  try {
    const bitmap = await createImageBitmap(file);
    const scale = Math.min(1, 2000 / Math.max(bitmap.width, bitmap.height));
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(bitmap.width * scale);
    canvas.height = Math.round(bitmap.height * scale);
    canvas.getContext("2d").drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    return await new Promise((resolve) => canvas.toBlob((blob) => resolve(blob || file), "image/jpeg", 0.92));
  } catch (err) {
    return file;
  }
}

function toBase64(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).split(",", 2)[1] || "");
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(blob);
  });
}

function show(level, title, detail) {
  const heading = document.createElement("strong");
  heading.textContent = title;
  const body = document.createElement("p");
  body.textContent = detail || "";
  result.className = "result " + level;
  result.replaceChildren(heading, body);
  result.hidden = false;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = photo.files[0];
  const pasted = text.value.trim();
  if (!file && !pasted) {
    show("error", "Choose your card", "Take or pick a photo of your QR card, or paste its text.");
    return;
  }
  if (!token.value.trim()) {
    show("error", "Network token missing", "Type the token the dealer told you.");
    token.focus();
    return;
  }

  send.disabled = true;
  send.textContent = "Sending...";
  show("info", "Sending...", "The collector is reading your card.");
  try {
    const body = { participant: nameInput.value.trim(), token: token.value };
    if (file) body.image = await toBase64(await shrink(file));
    else body.text = pasted;
    const response = await fetch("/api/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    let reply;
    try {
      reply = await response.json();
    } catch (err) {
      reply = { level: "error", title: "Unexpected reply", detail: "HTTP " + response.status };
    }
    show(reply.level || "error", reply.title || "Error", reply.detail);
  } catch (err) {
    show("error", "Could not reach the collector",
      "Check that this phone is on the same Wi-Fi as the laptop and that the collector is still running.");
  } finally {
    send.disabled = false;
    send.textContent = "Send share";
  }
});
