const BASE_HEADERS = {
  "Content-Type": "application/json"
};

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "";
const API_PREFIX = import.meta.env.VITE_API_PREFIX ?? "/api";

function getApiKey() {
  return localStorage.getItem("guardaxis.apiKey") || import.meta.env.VITE_GUARDAXIS_API_KEY || "";
}

export function getSessionToken() {
  return localStorage.getItem("guardaxis.sessionToken") || localStorage.getItem("session_token") || "";
}

export function setSessionToken(token) {
  localStorage.setItem("guardaxis.sessionToken", token);
  localStorage.setItem("session_token", token);
}

export function clearSessionToken() {
  localStorage.removeItem("guardaxis.sessionToken");
  localStorage.removeItem("session_token");
  localStorage.removeItem("guardaxis.analystId");
  localStorage.removeItem("guardaxis.analystEmail");
  localStorage.removeItem("guardaxis.analystRole");
  localStorage.removeItem("analyst_id");
  localStorage.removeItem("analyst_email");
  localStorage.removeItem("analyst_role");
}

export async function apiRequest(path, { method = "GET", body, headers = {}, responseType = "json" } = {}) {
  const normalizedPath = path.startsWith("/api") ? path : `${API_PREFIX}${path}`;
  const requestHeaders = {
    ...BASE_HEADERS,
    ...headers
  };
  const sessionToken = getSessionToken();
  if (sessionToken) {
    requestHeaders["x-session-token"] = sessionToken;
    requestHeaders.Authorization = `Bearer ${sessionToken}`;
  } else {
    const apiKey = getApiKey();
    if (apiKey) {
      requestHeaders["x-api-key"] = apiKey;
    }
  }

  const response = await fetch(`${API_BASE_URL}${normalizedPath}`, {
    method,
    headers: requestHeaders,
    body: body ? JSON.stringify(body) : undefined
  });

  if (!response.ok) {
    if (response.status === 401 && sessionToken) {
      clearSessionToken();
    }
    const detail = await response.text();
    let message = detail || `Request failed: ${response.status}`;
    try {
      const parsed = JSON.parse(detail);
      message = parsed.detail || parsed.message || message;
    } catch {
      // Keep the raw response text when the server does not return JSON.
    }
    throw new Error(message);
  }

  if (responseType === "blob") {
    return response.blob();
  }
  if (responseType === "text") {
    return response.text();
  }
  return response.json();
}

export async function login(organizationSlug, email, password = "", displayName = "") {
  const payload = await apiRequest("/login", {
    method: "POST",
    body: {
      organization_slug: organizationSlug,
      email,
      password,
      display_name: displayName || email
    }
  });
  const analyst = payload.analyst || {
    id: payload.analyst_id,
    email: payload.email,
    role: payload.roles?.[0] || "ANALYST",
    roles: payload.roles || ["ANALYST"]
  };

  setSessionToken(payload.session_token);
  localStorage.setItem("guardaxis.analystId", analyst.id || payload.analyst_id || "");
  localStorage.setItem("guardaxis.analystEmail", analyst.email || payload.email || "");
  localStorage.setItem("guardaxis.analystRole", analyst.role || payload.roles?.[0] || "ANALYST");
  localStorage.setItem("analyst_id", analyst.id || payload.analyst_id || "");
  localStorage.setItem("analyst_email", analyst.email || payload.email || "");
  localStorage.setItem("analyst_role", analyst.role || payload.roles?.[0] || "ANALYST");

  return { token: payload.session_token, analyst, payload };
}

export async function downloadFile(path, filename) {
  const blob = await apiRequest(path, { responseType: "blob" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}
