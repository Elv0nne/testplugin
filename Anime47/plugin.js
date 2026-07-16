(function () {
    /**
     * Anime47 plugin for SkyStream.
     * Ported from the CloudStream "Anime47Provider" (Kotlin) plugin.
     *
     * Anime47 exposes a JSON REST API (anime47.love/api) that requires a Bearer
     * token obtained via /auth/login. Since SkyStream has no per-plugin settings
     * UI for entering credentials, a fixed account is embedded below so the
     * plugin works out of the box. Replace ANIME47_EMAIL / ANIME47_PASSWORD with
     * your own Anime47 account if you want to use a different one.
     *
     * The "HY" (Hydrax/Abyss.to) server does not expose a normal HLS/mp4 URL.
     * Instead it ships an AES-CTR encrypted JSON blob describing CDN "sources",
     * and actual video bytes are served in fixed 2MB segments from
     * `{sub}.{domain}/sora/{size}/{token}`, where `token` is itself an AES-CTR
     * encrypted + double-base64 path that depends only on (md5Id, resId, size,
     * fragmentSize, segmentIndex) - i.e. NOT on time, so every segment token for
     * a given video can be precomputed once. We exploit that to build a
     * synthetic HLS playlist ("magic_m3u8:") listing every segment (each
     * wrapped in MAGIC_PROXY_v1 so the app sends the right Referer), which lets
     * SkyStream's player consume it like a normal HLS stream without needing a
     * custom network interceptor (which JS plugins cannot register).
     */

    // ===================== Config =====================

    const MAIN_URL = (typeof manifest !== "undefined" && manifest.baseUrl) || "https://anime47.best";
    const API_BASE_URL = "https://anime47.love/api";

    // Fixed Anime47 account used to obtain the API bearer token.
    const ANIME47_EMAIL = "sumaymanlon@gmail.com";
    const ANIME47_PASSWORD = "Kobe1234@";

    const UA = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36";

    const ABYSS_BASE_URL = "https://abysscdn.com";
    const HY_HOSTS = ["abysscdn.com", "playhydrax.com", "zplayer.io", "short.ink"];
    const FRAGMENT_SIZE = 2097152; // 2 MiB, must match server-side chunking

    // In-memory token cache (persists for the lifetime of the JS context).
    let cachedToken = null;

    // ===================== Small generic helpers =====================

    function safeParse(data) {
        if (!data) return null;
        if (typeof data === "object") return data;
        try {
            return JSON.parse(data);
        } catch (e) {
            return null;
        }
    }

    function toJsonPayload(value) {
        try {
            return JSON.stringify(value);
        } catch (e) {
            return String(value);
        }
    }

    function fixUrl(url) {
        if (!url) return null;
        const raw = String(url);
        if (raw.indexOf("via.placeholder.com") >= 0) return null;
        if (/^https?:\/\//i.test(raw)) return raw;
        if (raw.startsWith("//")) return "https:" + raw;
        const path = raw.startsWith("/") ? raw : "/" + raw;
        return /^https?:\/\//i.test(MAIN_URL) ? (MAIN_URL + path) : ("https:" + MAIN_URL + path);
    }

    function digitsOnly(str) {
        if (!str) return null;
        const digits = String(str).replace(/[^0-9]/g, "");
        return digits.length ? parseInt(digits, 10) : null;
    }

    async function getText(url, headers) {
        const res = await http_get(url, headers || {});
        return res && res.body ? res.body : "";
    }

    async function postText(url, headers, body) {
        try {
            const res = await http_post(url, headers, body);
            return res && res.body ? res.body : "";
        } catch (e) {
            const res = await http_post(url, body, headers);
            return res && res.body ? res.body : "";
        }
    }

    // ===================== Byte / encoding helpers =====================

    function bytesToHex(bytes) {
        let out = "";
        for (let i = 0; i < bytes.length; i++) {
            out += bytes[i].toString(16).padStart(2, "0");
        }
        return out;
    }

    function utf8ToBytes(str) {
        if (typeof TextEncoder !== "undefined") return new TextEncoder().encode(str);
        const out = [];
        const s = unescape(encodeURIComponent(str));
        for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i) & 0xff);
        return new Uint8Array(out);
    }

    function binaryStrToBytes(str) {
        const out = new Uint8Array(str.length);
        for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
        return out;
    }

    function bytesToBinaryStr(bytes) {
        let out = "";
        const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
        for (let i = 0; i < view.length; i++) out += String.fromCharCode(view[i]);
        return out;
    }

    function base64EncodeBytes(bytes) {
        const binStr = bytesToBinaryStr(bytes);
        if (typeof btoa === "function") return btoa(binStr);
        if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
        throw new Error("No base64 encoder available");
    }

    function base64DecodeToBytes(b64) {
        if (typeof atob === "function") return binaryStrToBytes(atob(b64));
        if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(b64, "base64"));
        throw new Error("No base64 decoder available");
    }

    // Double base64 encode (matches Kotlin doubleBase64: base64(base64(bytes)) with '=' stripped)
    function doubleBase64(binaryIsoStr) {
        const firstBytes = binaryStrToBytes(binaryIsoStr);
        const first = base64EncodeBytes(firstBytes).replace(/=/g, "");
        const secondBytes = utf8ToBytes(first);
        return base64EncodeBytes(secondBytes).replace(/=/g, "");
    }

    // ===================== Pure-JS MD5 (RFC 1321) =====================

    function md5(bytes) {
        function rotl(x, c) { return (x << c) | (x >>> (32 - c)); }
        function toUint32Array(input) {
            const nblk = ((input.length + 8) >> 6) + 1;
            const blks = new Uint32Array(nblk * 16);
            for (let i = 0; i < input.length; i++) {
                blks[i >> 2] |= input[i] << ((i % 4) * 8);
            }
            blks[input.length >> 2] |= 0x80 << ((input.length % 4) * 8);
            const bitLenLow = input.length * 8;
            blks[nblk * 16 - 2] = bitLenLow >>> 0;
            return blks;
        }

        const S = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
            5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
            4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
        ];
        const K = new Int32Array([
            -680876936, -389564586, 606105819, -1044525330, -176418897, 1200080426, -1473231341, -45705983,
            1770035416, -1958414417, -42063, -1990404162, 1804603682, -40341101, -1502002290, 1236535329,
            -165796510, -1069501632, 643717713, -373897302, -701558691, 38016083, -660478335, -405537848,
            568446438, -1019803690, -187363961, 1163531501, -1444681467, -51403784, 1735328473, -1926607734,
            -378558, -2022574463, 1839030562, -35309556, -1530992060, 1272893353, -155497632, -1094730640,
            681279174, -358537222, -722521979, 76029189, -640364487, -421815835, 530742520, -995338651,
            -198630844, 1126891415, -1416354905, -57434055, 1700485571, -1894986606, -1051523, -2054922799,
            1873313359, -30611744, -1560198380, 1309151649, -145523070, -1120210379, 718787259, -343485551
        ]);

        const blocks = toUint32Array(bytes);
        let a0 = 1732584193, b0 = -271733879, c0 = -1732584194, d0 = 271733878;

        for (let blockStart = 0; blockStart < blocks.length; blockStart += 16) {
            let a = a0, b = b0, c = c0, d = d0;
            for (let i = 0; i < 64; i++) {
                let f, g;
                if (i < 16) { f = (b & c) | (~b & d); g = i; }
                else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
                else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
                else { f = c ^ (b | ~d); g = (7 * i) % 16; }

                f = (f + a + K[i] + blocks[blockStart + g]) | 0;
                a = d;
                d = c;
                c = b;
                b = (b + rotl(f, S[i])) | 0;
            }
            a0 = (a0 + a) | 0;
            b0 = (b0 + b) | 0;
            c0 = (c0 + c) | 0;
            d0 = (d0 + d) | 0;
        }

        function toLeBytes(n) {
            return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];
        }

        return new Uint8Array([].concat(toLeBytes(a0), toLeBytes(b0), toLeBytes(c0), toLeBytes(d0)));
    }

    function md5Hex(bytes) {
        return bytesToHex(md5(bytes));
    }

    /** getKey() for a Number: each digit char -> its numeric value as a raw byte. */
    function keyForNumber(value) {
        const str = String(value);
        const bytes = new Uint8Array(str.length);
        for (let i = 0; i < str.length; i++) {
            const c = str[i];
            bytes[i] = (c >= "0" && c <= "9") ? (c.charCodeAt(0) - 48) : c.charCodeAt(0);
        }
        return md5Hex(bytes);
    }

    /** getKey() for a String: plain UTF-8 bytes. */
    function keyForString(value) {
        return md5Hex(utf8ToBytes(String(value)));
    }

    // ===================== AES-CTR via WebCrypto (falls back to Node crypto) =====================

    function getNodeCrypto() {
        try {
            if (typeof require === "function") return require("crypto");
        } catch (e) {}
        return null;
    }

    // AES-CTR with a 16-byte key derived from an MD5 hex string, IV = first 16 bytes of that
    // same hex string interpreted as raw ASCII bytes (mirrors the Kotlin implementation, which
    // uses keyHex.toByteArray(UTF-8) as both the AES key material and the IV source).
    async function aesCtrCrypt(dataBytes, keyHex, encrypt) {
        const keyBytes = utf8ToBytes(keyHex).slice(0, 16);
        const ivBytes = utf8ToBytes(keyHex).slice(0, 16);

        if (globalThis.crypto && globalThis.crypto.subtle && typeof globalThis.crypto.subtle.importKey === "function") {
            const algo = { name: "AES-CTR", counter: ivBytes, length: 64 };
            const imported = await globalThis.crypto.subtle.importKey("raw", keyBytes, { name: "AES-CTR" }, false, [encrypt ? "encrypt" : "decrypt"]);
            const result = encrypt
                ? await globalThis.crypto.subtle.encrypt(algo, imported, dataBytes)
                : await globalThis.crypto.subtle.decrypt(algo, imported, dataBytes);
            return new Uint8Array(result);
        }

        const nodeCrypto = getNodeCrypto();
        if (nodeCrypto && typeof nodeCrypto.createCipheriv === "function") {
            const fn = encrypt ? nodeCrypto.createCipheriv : nodeCrypto.createDecipheriv;
            const cipher = fn.call(nodeCrypto, "aes-128-ctr", Buffer.from(keyBytes), Buffer.from(ivBytes));
            const out = Buffer.concat([cipher.update(Buffer.from(dataBytes)), cipher.final()]);
            return new Uint8Array(out);
        }

        throw new Error("AES-CTR unavailable in this runtime");
    }

    async function aesCtrEncryptToIso(dataStr, keyHex) {
        const dataBytes = utf8ToBytes(dataStr);
        const encrypted = await aesCtrCrypt(dataBytes, keyHex, true);
        return bytesToBinaryStr(encrypted);
    }

    async function aesCtrDecryptFromIso(cipherIsoStr, keyHex) {
        const cipherBytes = binaryStrToBytes(cipherIsoStr);
        const decrypted = await aesCtrCrypt(cipherBytes, keyHex, false);
        // Decode as UTF-8, trimming trailing control chars the same way the Kotlin code does not
        // (Kotlin does not trim here; keep exact parity by returning raw UTF-8 text).
        if (typeof TextDecoder !== "undefined") return new TextDecoder().decode(decrypted);
        return bytesToBinaryStr(decrypted);
    }

    async function buildSegmentToken(md5Id, resId, size, index) {
        const path = "/mp4/" + md5Id + "/" + resId + "/" + size + "/" + FRAGMENT_SIZE + "/" + index;
        const key = keyForNumber(size);
        const encryptedIso = await aesCtrEncryptToIso(path, key);
        return doubleBase64(encryptedIso);
    }

    function mapSubtitleLabel(label) {
        const map = {
            "Vietnamese": ["tiếng việt", "vietnamese", "vietsub", "viet", "vi"],
            "English": ["tiếng anh", "english", "engsub", "eng", "en"]
        };
        const lower = String(label || "").trim().toLowerCase();
        if (!lower) return "Subtitle";
        for (const standardName in map) {
            const keywords = map[standardName];
            for (let i = 0; i < keywords.length; i++) {
                if (lower.indexOf(keywords[i]) >= 0) return standardName;
            }
        }
        const trimmed = String(label).trim();
        if (!trimmed) return trimmed;
        return trimmed.charAt(0).toUpperCase() + trimmed.slice(1);
    }

    // ===================== MAGIC_PROXY helpers (SkyStream built-in proxy) =====================

    function encodeBase64String(value) {
        return base64EncodeBytes(utf8ToBytes(String(value || "")));
    }

    function proxifyUrl(url, headers, referer, mirrorHosts) {
        return "MAGIC_PROXY_v2" + encodeBase64String(JSON.stringify({
            url,
            headers: headers || {},
            options: {
                referer: referer || "",
                mirrorHosts: mirrorHosts || []
            }
        }));
    }

    function proxifyUrlV1(url) {
        return "MAGIC_PROXY_v1" + encodeBase64String(String(url || ""));
    }

    // ===================== Hydrax / Abyss.to ("HY" server) extractor =====================
    //
    // Ported from AbyssVideoDownloader (github.com/abdlhay/AbyssVideoDownloader), same
    // reference the original CloudStream provider used. The HY server on Anime47 embeds
    // videos from abysscdn.com / playhydrax.com / zplayer.io. Those pages ship a base64
    // blob called `datas` containing an AES-CTR encrypted JSON payload that, once
    // decrypted, lists CDN "sources" (resolutions). Actual segment bytes are fetched from
    // `{sub}.{domain}/sora/{size}/{token}` in fixed FRAGMENT_SIZE (2MB) chunks, where
    // `token` is an AES-CTR encrypted + double-base64 path. Because the token only depends
    // on (md5Id, resId, size, FRAGMENT_SIZE, index) - not on time or a session - every
    // segment for a video can be precomputed, so we build one synthetic HLS playlist per
    // resolution ("magic_m3u8:...") listing all segments, wrapped in MAGIC_PROXY_v1 so the
    // app attaches the right Referer when fetching them.

    function isHydraxUrl(url) {
        try {
            const host = new URL(url).host;
            return HY_HOSTS.some(function (h) { return host.indexOf(h) >= 0; });
        } catch (e) {
            return false;
        }
    }

    function getHydraxVideoId(url) {
        try {
            const u = new URL(url);
            const host = u.host;
            if (host.indexOf("short.ink") >= 0) {
                const parts = url.split("/");
                return parts[parts.length - 1];
            }
            if (host.indexOf("abysscdn.com") >= 0 || host.indexOf("playhydrax.com") >= 0 || host.indexOf("zplayer.io") >= 0) {
                return u.searchParams.get("v");
            }
            return url;
        } catch (e) {
            return null;
        }
    }

    async function fetchHydraxMp4Metadata(videoId, referer) {
        const embedUrl = ABYSS_BASE_URL + "/?v=" + videoId;
        const html = await getText(embedUrl, { "Referer": referer, "User-Agent": UA });

        const scriptMatch = html.match(/const\s+datas\s*=\s*"([^"]*)"/);
        if (!scriptMatch) return null;
        const encodedDatas = scriptMatch[1];

        const decodedJsonBytes = base64DecodeToBytes(encodedDatas);
        const decodedJson = bytesToBinaryStr(decodedJsonBytes);
        const datasObj = safeParse(decodedJson);
        if (!datasObj || !datasObj.media) return null;

        const mediaKey = keyForString(datasObj.user_id + ":" + datasObj.slug + ":" + datasObj.md5_id);
        const decryptedJson = await aesCtrDecryptFromIso(datasObj.media, mediaKey);
        const video = safeParse(decryptedJson);
        if (!video || !video.mp4) return null;

        const mp4 = video.mp4;
        mp4.slug = datasObj.slug;
        mp4.md5_id = datasObj.md5_id;
        return mp4;
    }

    async function buildHydraxSegmentPlaylist(baseUrl, md5Id, resId, size) {
        const segmentCount = Math.ceil(size / FRAGMENT_SIZE);
        const lines = ["#EXTM3U", "#EXT-X-VERSION:3", "#EXT-X-TARGETDURATION:10", "#EXT-X-PLAYLIST-TYPE:VOD"];

        for (let index = 0; index < segmentCount; index++) {
            const token = await buildSegmentToken(md5Id, resId, size, index);
            const segUrl = baseUrl + "/sora/" + size + "/" + token;
            lines.push("#EXTINF:10.0,");
            lines.push(proxifyUrlV1(segUrl));
        }
        lines.push("#EXT-X-ENDLIST");

        return "magic_m3u8:" + encodeBase64String(lines.join("\n"));
    }

    async function getHydraxStreams(streamUrl, providerName, serverName, referer) {
        const videoId = getHydraxVideoId(streamUrl);
        if (!videoId) return [];
        const mp4 = await fetchHydraxMp4Metadata(videoId, referer);
        if (!mp4) return [];

        const md5Id = mp4.md5_id;
        const domain = (mp4.domains || []).filter(Boolean)[0];
        if (!md5Id || !domain) return [];

        const sources = (mp4.sources || []).filter(Boolean);
        const displayBaseName = (serverName && serverName.trim()) ? serverName : (providerName + " HY");

        const results = [];
        for (let i = 0; i < sources.length; i++) {
            const source = sources[i];
            if (!source || !source.sub || !source.size || source.res_id === undefined || source.res_id === null) continue;
            const baseUrl = "https://" + source.sub + "." + domain.substring(domain.indexOf(".") + 1);
            const quality = digitsOnly(source.label) || 0;

            try {
                const playlistUrl = await buildHydraxSegmentPlaylist(baseUrl, md5Id, source.res_id, source.size);
                results.push(new StreamResult({
                    url: playlistUrl,
                    source: displayBaseName + (quality ? " [" + quality + "p]" : ""),
                    quality: quality || undefined,
                    type: "hls",
                    referer: referer,
                    headers: { "Referer": referer, "User-Agent": UA }
                }));
            } catch (e) {
                // skip this resolution on error, keep others
            }
        }
        return results;
    }

    // ===================== Anime47 API auth =====================

    function looksLikeSessionExpired(text) {
        const t = String(text || "");
        return t.indexOf('"PRIVATE_MODE"') >= 0 ||
            t.indexOf('"Unauthorized"') >= 0 ||
            /"UNAUTHENTICATED"/i.test(t);
    }

    async function ensureToken(forceRelogin) {
        if (!forceRelogin && cachedToken) return cachedToken;

        if (!ANIME47_EMAIL || !ANIME47_PASSWORD || ANIME47_EMAIL.indexOf("REPLACE_WITH") === 0) {
            cachedToken = null;
            return null;
        }

        try {
            const body = JSON.stringify({ login: ANIME47_EMAIL, password: ANIME47_PASSWORD });
            const res = await http_post(API_BASE_URL + "/auth/login", {
                "Content-Type": "application/json",
                "Origin": MAIN_URL,
                "Referer": MAIN_URL + "/",
                "User-Agent": UA
            }, body);
            const json = safeParse(res && res.body);
            cachedToken = (json && json.access_token) ? json.access_token : null;
            return cachedToken;
        } catch (e) {
            cachedToken = null;
            return null;
        }
    }

    async function getAuthHeaders(forceRelogin) {
        const token = await ensureToken(forceRelogin);
        const headers = { "User-Agent": UA };
        if (token) headers["Authorization"] = "Bearer " + token;
        return headers;
    }

    async function fetchApi(url) {
        const headers = await getAuthHeaders(false);
        let text = await getText(url, headers);

        if (looksLikeSessionExpired(text)) {
            cachedToken = null;
            const retryHeaders = await getAuthHeaders(true);
            if (!retryHeaders.Authorization) {
                throw new Error("Trang web yêu cầu đăng nhập nhưng tài khoản chưa được cấu hình hợp lệ.");
            }
            text = await getText(url, retryHeaders);
            if (looksLikeSessionExpired(text)) {
                throw new Error("Phiên đăng nhập đã hết hạn và đăng nhập lại không thành công.");
            }
        }

        const json = safeParse(text);
        if (json === null) throw new Error("Không thể phân tích dữ liệu API (JSON không hợp lệ).");
        return json;
    }

    // ===================== Mapping helpers =====================

    function detectType(detail) {
        const title = (detail && detail.title) || "";
        if (/Hoạt Hình Trung Quốc/i.test(title)) return "anime"; // Cartoon-like; SkyStream has no direct "cartoon" media type distinct from series handling here
        return "anime";
    }

    function createMultimediaItem(title, poster, link, year, episodesStr) {
        const fixedLink = fixUrl(link);
        if (!fixedLink || !title) return null;
        return new MultimediaItem({
            title: title,
            url: fixedLink,
            posterUrl: fixUrl(poster) || "",
            type: "anime",
            year: year || undefined
        });
    }

    // ===================== Core Functions =====================

    const HOME_SECTIONS = [
        { path: "/anime/filter?lang=vi&sort=latest", name: "Anime Mới Cập Nhật" },
        { path: "/anime/filter?lang=vi&sort=rating", name: "Top Đánh Giá" },
        { path: "/anime/filter?lang=vi&type=tv", name: "Anime TV" },
        { path: "/anime/filter?lang=vi&type=movie", name: "Anime Movie" }
    ];

    async function getHome(cb) {
        try {
            const results = await Promise.all(HOME_SECTIONS.map(async function (section) {
                try {
                    const url = API_BASE_URL + section.path + "&page=1";
                    const response = await fetchApi(url);
                    const posts = (response && response.data && response.data.posts) || [];
                    const items = posts.map(function (post) {
                        return createMultimediaItem(
                            post.title,
                            post.poster,
                            post.link,
                            digitsOnly(post.year),
                            post.current_episode || post.episodes
                        );
                    }).filter(Boolean);
                    return { name: section.name, items: items };
                } catch (e) {
                    return { name: section.name, items: [] };
                }
            }));

            const home = {};
            results.forEach(function (r) {
                if (r.items.length) home[r.name] = r.items;
            });

            if (!Object.keys(home).length) {
                cb({ success: false, errorCode: "HOME_ERROR", message: "Cấu trúc dữ liệu trang chủ đã thay đổi hoặc tài khoản chưa kích hoạt." });
                return;
            }
            cb({ success: true, data: home });
        } catch (e) {
            cb({ success: false, errorCode: "HOME_ERROR", message: e.message || String(e) });
        }
    }

    async function search(query, cb) {
        try {
            const encoded = encodeURIComponent(query);
            const url = API_BASE_URL + "/search/full/?lang=vi&keyword=" + encoded + "&page=1";
            const response = await fetchApi(url);
            const results = (response && response.results) || [];

            const items = results.map(function (item) {
                return createMultimediaItem(
                    item.title,
                    item.image,
                    item.link,
                    null,
                    item.current_episode || item.episodes
                );
            }).filter(Boolean);

            cb({ success: true, data: items });
        } catch (e) {
            cb({ success: false, errorCode: "SEARCH_ERROR", message: e.message || String(e) });
        }
    }

    function extractAnimeId(url) {
        const trimmed = String(url || "").replace(/\/+$/, "");
        const match = trimmed.match(/(\d+)(?:\.html)?$/);
        return match ? match[1] : null;
    }

    async function load(url, cb) {
        try {
            const animeId = extractAnimeId(url);
            if (!animeId) throw new Error("Invalid anime ID from URL");

            const [infoResponse, episodeResponse, recsResponse] = await Promise.all([
                fetchApi(API_BASE_URL + "/anime/info/" + animeId + "?lang=vi"),
                fetchApi(API_BASE_URL + "/anime/" + animeId + "/episodes?lang=vi").catch(function () { return null; }),
                fetchApi(API_BASE_URL + "/anime/info/" + animeId + "/recommendations?lang=vi").catch(function () { return null; })
            ]);

            const detail = infoResponse && infoResponse.data;
            if (!detail) throw new Error("Data is null");

            const title = detail.title || "Unknown Title";
            const posterUrl = fixUrl(detail.poster) || "";
            const plot = detail.description || "";
            const tags = (detail.genres || []).map(function (g) { return g.name; }).filter(Boolean);
            const year = digitsOnly(detail.year);
            const type = detectType(detail);

            // Group episodes across teams/groups by episode number, same as the CloudStream
            // provider: each Episode payload carries the list of underlying episode IDs so
            // loadStreams can query every fansub/team variant for that episode number.
            const rawEpisodes = ((episodeResponse && episodeResponse.teams) || [])
                .reduce(function (acc, team) {
                    return acc.concat(team.groups || []);
                }, [])
                .reduce(function (acc, group) {
                    return acc.concat(group.episodes || []);
                }, [])
                .filter(function (e) { return e && e.number !== null && e.number !== undefined; });

            const byNumber = {};
            rawEpisodes.forEach(function (ep) {
                if (!byNumber[ep.number]) byNumber[ep.number] = [];
                if (byNumber[ep.number].indexOf(ep.id) < 0) byNumber[ep.number].push(ep.id);
            });

            const episodes = Object.keys(byNumber)
                .map(function (numStr) { return parseInt(numStr, 10); })
                .sort(function (a, b) { return a - b; })
                .map(function (number) {
                    return new Episode({
                        name: "Tập " + number,
                        url: JSON.stringify(byNumber[number]),
                        episode: number,
                        season: 1,
                        posterUrl: posterUrl
                    });
                });

            const recommendations = ((recsResponse && recsResponse.data) || []).map(function (item) {
                return createMultimediaItem(
                    item.title,
                    item.poster,
                    item.link,
                    digitsOnly(item.year),
                    item.current_episode || item.episodes
                );
            }).filter(Boolean);

            cb({
                success: true,
                data: new MultimediaItem({
                    title: title,
                    url: url,
                    posterUrl: posterUrl,
                    description: plot,
                    type: type,
                    year: year || undefined,
                    tags: tags.length ? tags : undefined,
                    episodes: episodes,
                    recommendations: recommendations.length ? recommendations : undefined
                })
            });
        } catch (e) {
            cb({ success: false, errorCode: "LOAD_ERROR", message: e.message || String(e) });
        }
    }

    async function loadStreams(data, cb) {
        try {
            let episodeIds;
            if (String(data).trim().startsWith("[")) {
                episodeIds = safeParse(data) || [];
            } else {
                const single = parseInt(data, 10);
                episodeIds = isNaN(single) ? [] : [single];
            }
            if (!episodeIds.length) throw new Error("No episode id");

            const referer = MAIN_URL + "/";
            const streamResults = [];

            await Promise.all(episodeIds.map(async function (id) {
                try {
                    const watchResponse = await fetchApi(API_BASE_URL + "/anime/watch/episode/" + id + "?lang=vi");
                    const streams = (watchResponse && watchResponse.streams) || [];

                    for (let i = 0; i < streams.length; i++) {
                        const stream = streams[i];
                        const streamUrl = stream && stream.url;
                        const serverName = stream && stream.server_name;
                        if (!streamUrl) continue;

                        if (isHydraxUrl(streamUrl)) {
                            try {
                                const hydraxStreams = await getHydraxStreams(streamUrl, "Anime47", serverName, referer);
                                streamResults.push.apply(streamResults, hydraxStreams);
                            } catch (e) {
                                // ignore this server, try others
                            }
                        } else {
                            // Direct/other servers (e.g. "FE") are HLS (.m3u8) streams. We must
                            // set type "hls" explicitly - without it the player may misdetect
                            // the stream (e.g. treat it as a short/static file and appear to
                            // "finish" instantly without playing any frames).
                            const streamHeaders = {
                                "Referer": referer,
                                "User-Agent": UA,
                                "sec-ch-ua": "\"Chromium\";v=\"120\", \"Not?A_Brand\";v=\"24\"",
                                "sec-ch-ua-mobile": "?1",
                                "sec-ch-ua-platform": "\"Android\""
                            };

                            if (streamUrl.indexOf("vlogphim.net") >= 0) {
                                streamHeaders["Origin"] = referer;
                                try {
                                    streamHeaders["authority"] = new URL(streamUrl).host;
                                } catch (e) {
                                    streamHeaders["authority"] = "pl.vlogphim.net";
                                }
                            }

                            streamResults.push(new StreamResult({
                                url: streamUrl,
                                source: serverName || "Anime47",
                                type: "hls",
                                referer: referer,
                                headers: streamHeaders
                            }));
                        }

                        if (stream && stream.subtitles) {
                            const subs = stream.subtitles
                                .filter(function (s) { return s && s.file; })
                                .map(function (s) { return { name: mapSubtitleLabel(s.label || "Vietnamese"), url: s.file }; });
                            if (subs.length && streamResults.length) {
                                streamResults[streamResults.length - 1].subtitles = subs;
                            }
                        }
                    }
                } catch (e) {
                    // ignore this episode id variant, other fansub teams may still work
                }
            }));

            const seen = {};
            const deduped = streamResults.filter(function (s) {
                const key = s.url + "|" + s.source;
                if (seen[key]) return false;
                seen[key] = true;
                return true;
            });

            cb({ success: true, data: deduped });
        } catch (e) {
            cb({ success: false, errorCode: "STREAM_ERROR", message: e.message || String(e) });
        }
    }

    // Export to global scope for namespaced IIFE capture
    globalThis.getHome = getHome;
    globalThis.search = search;
    globalThis.load = load;
    globalThis.loadStreams = loadStreams;
})();
