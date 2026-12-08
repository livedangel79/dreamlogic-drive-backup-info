"use strict";

const redirectUri = "https://livedangel79.github.io/dreamlogic-drive-backup-info/connect/";
const oauthScope = "https://www.googleapis.com/auth/drive";
const sessionKey = "dreamlogic.backup.oauth-attempt";
const handoffSession = "2b76c42c3a71683d77176cdb47886ace";
const handoffKey = {
  kty: "RSA",
  n: "h8Egbwedw1oBK-KeYIOsPD2UJ39-aInBM-DV6xPd6gKvvHtaHmxYZa2_zqxY1L1SK2smoRIwlQE6PeOuQOdcQd9kvCATCngj6Etx0ziKeu6NsGKr0MUmb1RM_PTKBrGOLmP-EsT7W8NzVyjG0pr8yq7AR2NdXz2h7-70uL9rGqTaZUeeksWKTeJZWgzBiFFK8ndqhyJYx7y5-RSWNjSoPKE-GDn_6PrultfbEt74xCDNpcwH2EbtHLReZdWAYzFQTAu_Fvg8yur1xawaL8V8t9zaN-llHXRI1OOXf8WxoxLBiSKp-99oADrVvFIgh92Ojs4YAhY_hTISfOMONC1frz-6vAEMBN9KhNF1FBDtVZPMEk1m4vyMhkY1coKF30ZBV1ooXlnqk6acjFuSIAsAgVtc0X4eVH11vmtcnLmAUyC8v6FnEPLeBAO6UaTR8GhmgIWVV4FKU2LoqOXJdwNs6g0W8fVXwKoryuSvaeElppRmZ2Wn3F-TVjDJRVOxqX8r",
  e: "AQAB",
  alg: "RSA-OAEP",
  ext: true,
};

const utf8 = new TextEncoder();
const fileInput = document.getElementById("client-file");
const authorizeButton = document.getElementById("authorize");
const status = document.getElementById("status");
const setup = document.getElementById("setup");
const complete = document.getElementById("complete");
const download = document.getElementById("download");
const restart = document.getElementById("restart");
let chosenClient;

function base64(bytes) {
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
}

function base64url(bytes) {
  return base64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function privateClient(value) {
  if (!value || !/^[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$/.test(value.client_id || "") ||
      !/^[A-Za-z0-9_-]{12,256}$/.test(value.client_secret || "")) {
    throw new Error("웹 애플리케이션 OAuth JSON을 선택해 주세요.");
  }
  return { client_id: value.client_id, client_secret: value.client_secret };
}

function displayFailure(message) {
  status.textContent = message;
  restart.hidden = false;
}

async function makeEnvelope(client, token) {
  const { subtle } = crypto;
  const keys = crypto.getRandomValues(new Uint8Array(64));
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const wrappedKey = await subtle.importKey(
    "jwk", handoffKey, { name: "RSA-OAEP", hash: "SHA-1" }, false, ["encrypt"],
  );
  const cipherKey = await subtle.importKey("raw", keys.slice(0, 32), "AES-CBC", false, ["encrypt"]);
  const signer = await subtle.importKey(
    "raw", keys.slice(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const plaintext = utf8.encode(JSON.stringify({ ...client, token_json: JSON.stringify(token) }));
  try {
    const wrapped = new Uint8Array(await subtle.encrypt("RSA-OAEP", wrappedKey, keys));
    const ciphertext = new Uint8Array(await subtle.encrypt({ name: "AES-CBC", iv }, cipherKey, plaintext));
    const header = utf8.encode(`DreamLogic Drive authorization v2:${handoffSession}`);
    const signed = new Uint8Array(header.length + wrapped.length + iv.length + ciphertext.length);
    let offset = 0;
    for (const part of [header, wrapped, iv, ciphertext]) {
      signed.set(part, offset);
      offset += part.length;
    }
    const mac = new Uint8Array(await subtle.sign("HMAC", signer, signed));
    return JSON.stringify({
      version: 2,
      session: handoffSession,
      iv: base64(iv),
      wrapped: base64(wrapped),
      ciphertext: base64(ciphertext),
      mac: base64(mac),
    });
  } finally {
    keys.fill(0);
    plaintext.fill(0);
  }
}

async function beginAuthorization() {
  if (!chosenClient) return;
  authorizeButton.disabled = true;
  try {
    const state = base64url(crypto.getRandomValues(new Uint8Array(32)));
    const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
    const challenge = base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(verifier))));
    sessionStorage.setItem(sessionKey, JSON.stringify({
      client: chosenClient,
      state,
      verifier,
      issuedAt: Date.now(),
    }));
    const query = new URLSearchParams({
      client_id: chosenClient.client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: oauthScope,
      access_type: "offline",
      prompt: "consent",
      state,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    location.assign(`https://accounts.google.com/o/oauth2/v2/auth?${query}`);
  } catch {
    displayFailure("이 브라우저에서 연결을 시작하지 못했습니다. Chrome 또는 Safari에서 다시 열어 주세요.");
  }
}

async function finishAuthorization(params) {
  setup.hidden = true;
  try {
    const serialized = sessionStorage.getItem(sessionKey);
    sessionStorage.removeItem(sessionKey);
    const attempt = JSON.parse(serialized);
    if (!attempt || Date.now() - attempt.issuedAt > 600_000 ||
        params.getAll("state").length !== 1 || attempt.state !== params.get("state")) {
      throw new Error("연결 시간이 지났거나 다른 탭에서 왔습니다. 같은 탭에서 다시 연결해 주세요.");
    }
    if (params.has("error")) {
      throw new Error("Google 동의가 완료되지 않았습니다. 로그인 화면의 안내를 확인해 주세요.");
    }
    const code = params.get("code");
    if (!code || code.length > 2048 || params.getAll("code").length !== 1) {
      throw new Error("Google 승인 응답을 받지 못했습니다. 다시 연결해 주세요.");
    }
    const client = privateClient(attempt.client);
    status.textContent = "Google Drive 인증을 발급받고 있습니다.";
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 25_000);
    let response;
    try {
      response = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        body: new URLSearchParams({
          ...client,
          grant_type: "authorization_code",
          code,
          redirect_uri: redirectUri,
          code_verifier: attempt.verifier,
        }),
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
    if (!response.ok) {
      const failure = (await response.json().catch(() => null))?.error;
      const reason = ["invalid_grant", "invalid_client", "redirect_uri_mismatch", "invalid_request"].includes(failure)
        ? ` (${failure})`
        : "";
      throw new Error(`Google 인증 발급에 실패했습니다. 오류 코드 DL-MOBILE-TOKEN-${response.status}${reason}`);
    }
    const granted = await response.json();
    const expires = Number(granted.expires_in);
    if (!granted.access_token || !granted.refresh_token ||
        String(granted.token_type).toLowerCase() !== "bearer" ||
        !Number.isFinite(expires) || expires < 1 ||
        (granted.scope && !granted.scope.split(" ").includes(oauthScope))) {
      throw new Error("Google이 서버용 Drive 인증을 발급하지 않았습니다. 오류 코드 DL-MOBILE-GRANT");
    }
    const envelope = await makeEnvelope(client, {
      access_token: granted.access_token,
      refresh_token: granted.refresh_token,
      token_type: granted.token_type,
      expiry: new Date(Date.now() + expires * 1_000).toISOString(),
    });
    download.href = URL.createObjectURL(new Blob([envelope], { type: "application/octet-stream" }));
    download.download = `DreamLogic-Drive-Authorization-${new Date().toISOString().replace(/[^0-9]/g, "")}.sealed`;
    complete.hidden = false;
    status.textContent = "Google 동의가 완료됐습니다.";
  } catch (error) {
    const message = error instanceof Error && /^(연결 시간이|Google 동의가|Google 승인 응답을|Google 인증 발급에|Google이 서버용)/.test(error.message)
      ? error.message
      : "인증 파일을 만드는 중 오류가 발생했습니다. 오류 코드 DL-MOBILE-FLOW";
    displayFailure(message);
  }
}

function initialize() {
  restart.addEventListener("click", () => location.replace(redirectUri));
  if (!crypto.subtle) {
    displayFailure("Chrome 또는 Safari에서 HTTPS 연결 페이지를 열어 주세요.");
    return;
  }
  const query = new URLSearchParams(location.search);
  const fragment = new URLSearchParams(location.hash.slice(1));
  const hasAuthorization = (params) => ["code", "error", "state"].some((name) => params.has(name));
  const queryResponse = hasAuthorization(query);
  const fragmentResponse = hasAuthorization(fragment);
  if (queryResponse || fragmentResponse) {
    history.replaceState(null, "", redirectUri);
    if (queryResponse && fragmentResponse) {
      try { sessionStorage.removeItem(sessionKey); } catch {}
      setup.hidden = true;
      displayFailure("Google 응답에 중복된 인증 정보가 있습니다. 오류 코드 DL-MOBILE-REDIRECT");
      return;
    }
    void finishAuthorization(queryResponse ? query : fragment);
    return;
  }
  try { sessionStorage.removeItem(sessionKey); } catch {}
  fileInput.addEventListener("change", async () => {
    chosenClient = undefined;
    authorizeButton.disabled = true;
    status.textContent = "";
    try {
      const [file] = fileInput.files;
      if (!file) return;
      if (file.size > 32_768) throw new Error();
      chosenClient = privateClient(JSON.parse(await file.text()).web);
      authorizeButton.disabled = false;
    } catch {
      displayFailure("Google Cloud에서 받은 웹 애플리케이션 OAuth JSON을 선택해 주세요.");
    }
  });
  authorizeButton.addEventListener("click", beginAuthorization);
}

initialize();
