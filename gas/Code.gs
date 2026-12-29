const DEFAULT_CONFIG = {
  focus: 25,
  short: 5,
  long: 15,
  sound: true,
  theme: "system",
  accent: "#d76658",
  background: "#f7f5f2",
  font: "system",
  layoutOrder: ["timer", "tasks"],
  showHistory: true,
  version: "v1.2.0",
  announcement: "",
  changelog: ""
};

const STATE_CHUNK_SIZE = 40000;
const MAX_STATE_SIZE = 1500000;

function doGet() {
  const template = HtmlService.createTemplateFromFile("Bridge");
  template.allowedOrigin = PropertiesService.getScriptProperties().getProperty("ALLOWED_ORIGIN")
    || "https://jjjiiimmmmm.github.io";
  return template.evaluate()
    .setTitle("Pomodoro API bridge")
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}

function dispatch(request) {
  try {
    return { ok: true, data: routeRequest_(request) };
  } catch (error) {
    return {
      ok: false,
      status: Number(error.status) || 500,
      error: error.message || "伺服器要求失敗。"
    };
  }
}

function setupDatabase() {
  const spreadsheetId = requiredProperty_("SPREADSHEET_ID");
  requiredProperty_("GOOGLE_CLIENT_ID");
  const superAdminEmail = requiredProperty_("SUPERADMIN_EMAIL").toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(superAdminEmail)) {
    throw apiError_(400, "SUPERADMIN_EMAIL 必須是有效的電子郵件地址。");
  }
  UrlFetchApp.fetch("https://oauth2.googleapis.com/tokeninfo", { muteHttpExceptions: true });
  const spreadsheet = SpreadsheetApp.openById(spreadsheetId);
  ensureSheet_(spreadsheet, "Users", ["email", "role", "createdAt"]);
  ensureSheet_(spreadsheet, "States", ["email", "chunk", "updatedAt", "json"]);
  ensureSheet_(spreadsheet, "Applications", ["id", "email", "status", "createdAt"]);
  const configSheet = ensureSheet_(spreadsheet, "Config", ["key", "value"]);
  if (configSheet.getLastRow() < 2) {
    configSheet.getRange(2, 1, 1, 2).setValues([["settings", JSON.stringify(DEFAULT_CONFIG)]]);
  }
}

function routeRequest_(request) {
  if (!request || typeof request !== "object") throw apiError_(400, "要求格式錯誤。");
  const path = String(request.path || "");
  const method = String(request.method || "GET").toUpperCase();
  let body = request.body || {};
  if (typeof body === "string") {
    try {
      body = body ? JSON.parse(body) : {};
    } catch (_error) {
      throw apiError_(400, "要求內容不是有效的 JSON。");
    }
  }

  if (path === "/api/public-config" && method === "GET") {
    return {
      config: readConfig_(),
      googleClientId: requiredProperty_("GOOGLE_CLIENT_ID")
    };
  }

  if (path === "/api/auth/login" && method === "POST") {
    const claims = verifyIdToken_(body.idToken || request.idToken);
    return { user: ensureUser_(claims.email) };
  }

  if (path === "/api/auth/me" && method === "GET" && !request.idToken) {
    return { user: null };
  }

  const user = requireUser_(request.idToken);
  if (path === "/api/auth/me" && method === "GET") return { user: user };
  if (path === "/api/auth/logout" && method === "POST") return { success: true };

  if (path === "/api/auth/admin-application" && method === "POST") {
    return { message: submitApplication_(user.email) };
  }

  if (path === "/api/state" && method === "GET") return readState_(user.email);
  if (path === "/api/state" && method === "PUT") {
    return writeState_(user.email, body.state, body.baseUpdatedAt);
  }

  if (path === "/api/admin/applications" && method === "GET") {
    requireSuperAdmin_(user);
    return { applications: listApplications_() };
  }

  const applicationMatch = path.match(/^\/api\/admin\/applications\/([a-f0-9-]+)\/(approve|reject)$/i);
  if (applicationMatch && method === "POST") {
    requireSuperAdmin_(user);
    return decideApplication_(applicationMatch[1], applicationMatch[2]);
  }

  if (path === "/api/admin/config" && method === "PUT") {
    requireAdmin_(user);
    return { config: writeConfig_(body) };
  }

  throw apiError_(404, "找不到這個 API。");
}

function requiredProperty_(name) {
  const value = PropertiesService.getScriptProperties().getProperty(name);
  if (!value) throw apiError_(500, "Apps Script 尚未設定 " + name + "。");
  return value.trim();
}

function spreadsheet_() {
  return SpreadsheetApp.openById(requiredProperty_("SPREADSHEET_ID"));
}

function ensureSheet_(spreadsheet, name, headers) {
  let sheet = spreadsheet.getSheetByName(name);
  if (!sheet) sheet = spreadsheet.insertSheet(name);
  if (sheet.getLastRow() === 0) sheet.getRange(1, 1, 1, headers.length).setValues([headers]);
  return sheet;
}

function verifyIdToken_(token) {
  if (typeof token !== "string" || token.length < 100) throw apiError_(401, "請先使用 Google 帳號登入。");
  const cacheKey = "google-id:" + Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    token,
    Utilities.Charset.UTF_8
  ).map(function (byte) {
    return ("0" + ((byte + 256) % 256).toString(16)).slice(-2);
  }).join("");
  const cache = CacheService.getScriptCache();
  const cachedEmail = cache.get(cacheKey);
  if (cachedEmail) return { email: cachedEmail };

  const response = UrlFetchApp.fetch(
    "https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(token),
    { muteHttpExceptions: true }
  );
  if (response.getResponseCode() !== 200) throw apiError_(401, "Google 登入已失效，請重新登入。");

  const claims = JSON.parse(response.getContentText());
  const clientId = requiredProperty_("GOOGLE_CLIENT_ID");
  const issuer = claims.iss;
  if (claims.aud !== clientId
      || (issuer !== "accounts.google.com" && issuer !== "https://accounts.google.com")
      || (claims.email_verified !== "true" && claims.email_verified !== true)
      || typeof claims.email !== "string"
      || !Number.isFinite(Number(claims.exp))
      || Number(claims.exp) * 1000 <= Date.now()) {
    throw apiError_(401, "Google 帳號驗證失敗，請重新登入。");
  }

  const email = claims.email.trim().toLowerCase();
  const cacheSeconds = Math.floor(Number(claims.exp) - Date.now() / 1000);
  if (cacheSeconds > 0) cache.put(cacheKey, email, Math.min(300, cacheSeconds));
  return { email: email };
}

function requireUser_(token) {
  const claims = verifyIdToken_(token);
  const user = findUser_(claims.email);
  if (!user) throw apiError_(401, "登入狀態已失效，請重新登入。");
  return user;
}

function ensureUser_(email) {
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const sheet = spreadsheet_().getSheetByName("Users");
    if (!sheet) throw apiError_(500, "資料表尚未初始化，請先執行 setupDatabase。");
    const row = findUserRow_(sheet, email);
    const superAdminEmail = (PropertiesService.getScriptProperties().getProperty("SUPERADMIN_EMAIL") || "")
      .trim().toLowerCase();
    if (row) {
      const current = sheet.getRange(row, 1, 1, 3).getValues()[0];
      if (email === superAdminEmail && current[1] !== "superadmin") {
        sheet.getRange(row, 2).setValue("superadmin");
        current[1] = "superadmin";
      }
      return { id: email, email: email, role: current[1] };
    }
    const role = email === superAdminEmail ? "superadmin" : "user";
    sheet.appendRow([email, role, new Date().toISOString()]);
    return { id: email, email: email, role: role };
  } finally {
    lock.releaseLock();
  }
}

function findUser_(email) {
  const sheet = spreadsheet_().getSheetByName("Users");
  if (!sheet) throw apiError_(500, "資料表尚未初始化，請先執行 setupDatabase。");
  const row = findUserRow_(sheet, email);
  if (!row) return null;
  const values = sheet.getRange(row, 1, 1, 3).getValues()[0];
  return { id: values[0], email: values[0], role: values[1] };
}

function findUserRow_(sheet, email) {
  const lastRow = sheet.getLastRow();
  if (lastRow < 2) return 0;
  const emails = sheet.getRange(2, 1, lastRow - 1, 1).getValues();
  const target = email.trim().toLowerCase();
  for (let index = 0; index < emails.length; index += 1) {
    if (String(emails[index][0]).trim().toLowerCase() === target) return index + 2;
  }
  return 0;
}

function readConfig_() {
  const sheet = spreadsheet_().getSheetByName("Config");
  if (!sheet) throw apiError_(500, "資料表尚未初始化，請先執行 setupDatabase。");
  const values = sheet.getDataRange().getValues();
  for (let index = 1; index < values.length; index += 1) {
    if (values[index][0] === "settings") {
      try {
        return Object.assign({}, DEFAULT_CONFIG, JSON.parse(values[index][1]));
      } catch (_error) {
        throw apiError_(500, "試算表中的全域設定格式錯誤。");
      }
    }
  }
  return Object.assign({}, DEFAULT_CONFIG);
}

function writeConfig_(input) {
  const config = Object.assign({}, readConfig_(), input);
  const integerRanges = { focus: 180, short: 60, long: 90 };
  Object.keys(integerRanges).forEach(function (key) {
    if (!Number.isInteger(config[key]) || config[key] < 1 || config[key] > integerRanges[key]) {
      throw apiError_(400, "計時設定超出允許範圍。");
    }
  });
  if (typeof config.version !== "string" || config.version.length > 20
      || typeof config.announcement !== "string" || config.announcement.length > 500
      || typeof config.changelog !== "string" || config.changelog.length > 5000
      || !/^#[0-9a-f]{6}$/i.test(config.accent)
      || !/^#[0-9a-f]{6}$/i.test(config.background)
      || !["system", "serif", "rounded"].includes(config.font)
      || typeof config.sound !== "boolean"
      || !Array.isArray(config.layoutOrder)
      || config.layoutOrder.length !== 2
      || !["timer", "tasks"].every(function (item) { return config.layoutOrder.includes(item); })) {
    throw apiError_(400, "全域設定格式錯誤。");
  }

  const sheet = spreadsheet_().getSheetByName("Config");
  const values = sheet.getDataRange().getValues();
  for (let index = 1; index < values.length; index += 1) {
    if (values[index][0] === "settings") {
      sheet.getRange(index + 1, 2).setValue(JSON.stringify(config));
      return config;
    }
  }
  sheet.appendRow(["settings", JSON.stringify(config)]);
  return config;
}

function readState_(email) {
  const sheet = spreadsheet_().getSheetByName("States");
  if (!sheet) throw apiError_(500, "資料表尚未初始化，請先執行 setupDatabase。");
  const rows = sheet.getDataRange().getValues().slice(1)
    .filter(function (row) { return String(row[0]).toLowerCase() === email; })
    .sort(function (left, right) { return Number(left[1]) - Number(right[1]); });
  if (!rows.length) return { state: null, updatedAt: null };
  const json = rows.map(function (row) { return row[3]; }).join("");
  try {
    return { state: JSON.parse(json), updatedAt: rows[0][2] };
  } catch (_error) {
    throw apiError_(500, "試算表中的使用者資料格式錯誤。");
  }
}

function writeState_(email, state, baseUpdatedAt) {
  if (!state || typeof state !== "object" || Array.isArray(state)) {
    throw apiError_(400, "要同步的資料格式錯誤。");
  }
  if (baseUpdatedAt !== null && typeof baseUpdatedAt !== "string") {
    throw apiError_(400, "同步版本格式錯誤。");
  }
  const json = JSON.stringify(state);
  if (json.length > MAX_STATE_SIZE) throw apiError_(413, "資料量過大，無法同步到試算表。");

  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const current = readState_(email);
    if (current.updatedAt !== baseUpdatedAt) throw apiError_(409, "雲端資料已更新，請選擇要保留的版本。");
    const updatedAt = new Date().toISOString();
    const sheet = spreadsheet_().getSheetByName("States");
    for (let row = sheet.getLastRow(); row >= 2; row -= 1) {
      if (String(sheet.getRange(row, 1).getValue()).toLowerCase() === email) sheet.deleteRow(row);
    }
    const chunks = [];
    for (let offset = 0; offset < json.length;) {
      let end = Math.min(offset + STATE_CHUNK_SIZE, json.length);
      const lastCodeUnit = json.charCodeAt(end - 1);
      const nextCodeUnit = json.charCodeAt(end);
      if (end < json.length && lastCodeUnit >= 0xD800 && lastCodeUnit <= 0xDBFF
          && nextCodeUnit >= 0xDC00 && nextCodeUnit <= 0xDFFF) {
        end -= 1;
      }
      chunks.push([
        email,
        chunks.length,
        updatedAt,
        json.slice(offset, end)
      ]);
      offset = end;
    }
    if (!chunks.length) chunks.push([email, 0, updatedAt, "{}"]);
    sheet.getRange(sheet.getLastRow() + 1, 1, chunks.length, 4).setValues(chunks);
    return { state: state, updatedAt: updatedAt };
  } finally {
    lock.releaseLock();
  }
}

function submitApplication_(email) {
  const sheet = spreadsheet_().getSheetByName("Applications");
  if (!sheet) throw apiError_(500, "資料表尚未初始化，請先執行 setupDatabase。");
  const values = sheet.getDataRange().getValues();
  for (let index = 1; index < values.length; index += 1) {
    if (String(values[index][1]).toLowerCase() === email && values[index][2] === "pending") {
      return "管理員申請已送出，請等待審核。";
    }
  }
  sheet.appendRow([Utilities.getUuid(), email, "pending", new Date().toISOString()]);
  return "管理員申請已送出，請等待審核。";
}

function listApplications_() {
  const sheet = spreadsheet_().getSheetByName("Applications");
  if (!sheet) throw apiError_(500, "資料表尚未初始化，請先執行 setupDatabase。");
  return sheet.getDataRange().getValues().slice(1)
    .filter(function (row) { return row[2] === "pending"; })
    .map(function (row) { return { id: row[0], email: row[1] }; });
}

function decideApplication_(id, decision) {
  const sheet = spreadsheet_().getSheetByName("Applications");
  const values = sheet.getDataRange().getValues();
  for (let index = 1; index < values.length; index += 1) {
    if (values[index][0] !== id || values[index][2] !== "pending") continue;
    const row = index + 1;
    const email = String(values[index][1]).toLowerCase();
    let userRow = 0;
    if (decision === "approve") {
      const users = spreadsheet_().getSheetByName("Users");
      userRow = findUserRow_(users, email);
      if (!userRow) throw apiError_(404, "找不到申請者帳號。");
    }
    sheet.getRange(row, 3).setValue(decision === "approve" ? "approved" : "rejected");
    if (decision === "approve") spreadsheet_().getSheetByName("Users").getRange(userRow, 2).setValue("admin");
    return { success: true };
  }
  throw apiError_(404, "找不到待審核的申請。");
}

function requireAdmin_(user) {
  if (user.role !== "admin" && user.role !== "superadmin") throw apiError_(403, "需要管理員權限。");
}

function requireSuperAdmin_(user) {
  if (user.role !== "superadmin") throw apiError_(403, "需要 SuperAdmin 權限。");
}

function apiError_(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}
