const API_BASE_URL = "/api";
const AUTHENTICATION_REQUIRED = "urn:pwsafe-service:problem:authentication-required";

export type ProblemDetails = {
  type: string;
  title: string;
  status: number;
  detail?: string;
};

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly type: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

function getCsrfToken(): string {
  return (window as any).__PWSAFE_CSRF_TOKEN || "";
}

function apiHeaders(extra?: Record<string, string>): Record<string, string> {
  return { "X-PWSAFE-CSRF-Token": getCsrfToken(), ...extra };
}

async function apiError(response: Response, fallback: string): Promise<ApiError> {
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/problem+json")) {
    const problem = (await response.json()) as ProblemDetails;
    return new ApiError(problem.detail || problem.title || fallback, response.status, problem.type);
  }

  const text = (await response.text()).trim();
  return new ApiError(text || fallback, response.status, "about:blank");
}

async function apiFetch(url: string, init?: RequestInit): Promise<Response> {
  const response = await fetch(url, { ...init, credentials: "include" });
  if (response.status === 401) {
    const error = await apiError(response, "Authentication required");
    if (error.type === AUTHENTICATION_REQUIRED) {
      window.location.href = "/web/login?expired=true";
    }
    throw error;
  }
  return response;
}

export type SafeFile = {
  id: string;
  name: string;
  path: string;
  lastModified: string;
  provider: string;
};

export type Entry = {
  uuid: string;
  title: string;
  username: string;
  url?: string;
  notes?: string;
};

export type Group = {
  name: string;
  groups?: Group[];
  entries?: Entry[];
};

export type SafeStructure = {
  groups: Group[];
  entries: Entry[];
};

export type EntryPasswordResponse = {
  password: string;
};

export type Provider = {
  id: string;
  displayName: string;
  icon: string;
  brandColor: string;
};

export type ProvidersResponse = {
  providers: Provider[];
};

export type ProviderStatus = {
  connected: boolean;
  needsReauth: boolean;
  accountName?: string;
  accountEmail?: string;
  lastSyncTime?: string;
  nextSyncAt?: string;
};

export type ProviderAuthURL = {
  url: string;
};

export type ProviderFile = {
  id: string;
  name: string;
  path: string;
  selected: boolean;
};

export type ProviderFilesResponse = {
  files: ProviderFile[];
};

export type ProviderSyncResult = {
  name: string;
  success: boolean;
  lastModified?: string;
  error?: string;
};

export type ProviderSyncResponse = {
  results: ProviderSyncResult[];
};

export class ApiClient {
  // Safe APIs

  async listSafes(): Promise<SafeFile[]> {
    const response = await apiFetch(`${API_BASE_URL}/safes`, {
      headers: apiHeaders(),
    });
    if (!response.ok) {
      throw await apiError(response, "Failed to fetch safes");
    }
    return response.json();
  }

  async unlockSafe(id: string, password: string): Promise<SafeStructure> {
    const response = await apiFetch(`${API_BASE_URL}/safes/${id}/unlock`, {
      method: "POST",
      headers: apiHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ password }),
    });

    if (!response.ok) {
      throw await apiError(response, "Failed to unlock safe");
    }

    return response.json();
  }

  async getEntryPassword(id: string, password: string, entryUuid: string): Promise<string> {
    const response = await apiFetch(`${API_BASE_URL}/safes/${id}/entry`, {
      method: "POST",
      headers: apiHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ password, entryUuid }),
    });

    if (!response.ok) {
      throw await apiError(response, "Failed to get entry password");
    }

    const data: EntryPasswordResponse = await response.json();
    return data.password;
  }

  // Provider APIs

  async listProviders(): Promise<ProvidersResponse> {
    const response = await apiFetch(`${API_BASE_URL}/providers`, {
      headers: apiHeaders(),
    });
    if (!response.ok) {
      throw await apiError(response, "Failed to list providers");
    }
    return response.json();
  }

  async getProviderStatus(providerId: string): Promise<ProviderStatus> {
    const response = await apiFetch(`${API_BASE_URL}/providers/${providerId}/status`, {
      headers: apiHeaders(),
    });
    if (!response.ok) {
      throw await apiError(response, `Failed to get ${providerId} status`);
    }
    return response.json();
  }

  async getProviderAuthUrl(providerId: string): Promise<ProviderAuthURL> {
    const response = await apiFetch(`${API_BASE_URL}/providers/${providerId}/auth/url`, {
      headers: apiHeaders(),
    });
    if (!response.ok) {
      throw await apiError(response, `Failed to get ${providerId} auth URL`);
    }
    return response.json();
  }

  async disconnectProvider(providerId: string): Promise<{ success: boolean }> {
    const response = await apiFetch(`${API_BASE_URL}/providers/${providerId}/disconnect`, {
      method: "POST",
      headers: apiHeaders(),
    });
    if (!response.ok) {
      throw await apiError(response, `Failed to disconnect ${providerId}`);
    }
    return response.json();
  }

  async getProviderFiles(providerId: string): Promise<ProviderFilesResponse> {
    const response = await apiFetch(`${API_BASE_URL}/providers/${providerId}/files`, {
      headers: apiHeaders(),
    });
    if (!response.ok) {
      throw await apiError(response, `Failed to get ${providerId} files`);
    }
    return response.json();
  }

  async saveProviderFiles(providerId: string, files: ProviderFile[]): Promise<{ success: boolean }> {
    const response = await apiFetch(`${API_BASE_URL}/providers/${providerId}/files`, {
      method: "PUT",
      headers: apiHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ files }),
    });
    if (!response.ok) {
      throw await apiError(response, `Failed to save ${providerId} files`);
    }
    return response.json();
  }

  async syncProvider(providerId: string): Promise<ProviderSyncResponse> {
    const response = await apiFetch(`${API_BASE_URL}/providers/${providerId}/sync`, {
      method: "POST",
      headers: apiHeaders(),
    });
    if (!response.ok) {
      throw await apiError(response, `Failed to sync ${providerId} files`);
    }
    return response.json();
  }

  // Static provider APIs

  async uploadStaticSafe(file: File, overwrite?: boolean): Promise<{ success: boolean; name: string; exists?: boolean }> {
    const formData = new FormData();
    formData.append("file", file);

    const url = overwrite ? `${API_BASE_URL}/providers/static/files?overwrite=true` : `${API_BASE_URL}/providers/static/files`;

    const response = await apiFetch(url, {
      method: "POST",
      headers: apiHeaders(),
      body: formData,
    });

    if (response.status === 409) {
      const data = await response.json();
      return { success: false, name: data.name, exists: true };
    }

    if (!response.ok) {
      throw await apiError(response, "Failed to upload safe");
    }

    const data = await response.json();
    return { success: true, name: data.name };
  }

  async deleteStaticSafe(id: string): Promise<{ success: boolean }> {
    const response = await apiFetch(`${API_BASE_URL}/providers/static/files/${id}`, {
      method: "DELETE",
      headers: apiHeaders(),
    });
    if (!response.ok) {
      throw await apiError(response, "Failed to delete safe");
    }
    return response.json();
  }

  // Auth APIs

  async getAuthStatus(): Promise<{ mode: string; authenticated: boolean }> {
    const response = await fetch(`${API_BASE_URL}/auth/status`, { credentials: "include" });
    return response.json();
  }

  async authSetup(mode: string, password?: string): Promise<void> {
    const response = await fetch(`${API_BASE_URL}/auth/setup`, {
      method: "POST",
      headers: apiHeaders({ "Content-Type": "application/json" }),
      credentials: "include",
      body: JSON.stringify({ mode, password }),
    });
    if (!response.ok) throw await apiError(response, "Setup failed");
  }

  async login(password: string): Promise<void> {
    const response = await fetch(`${API_BASE_URL}/auth/login`, {
      method: "POST",
      headers: apiHeaders({ "Content-Type": "application/json" }),
      credentials: "include",
      body: JSON.stringify({ password }),
    });
    if (!response.ok) throw await apiError(response, "Login failed");
  }

  async logout(): Promise<void> {
    await fetch(`${API_BASE_URL}/auth/logout`, {
      method: "POST",
      headers: apiHeaders(),
      credentials: "include",
    });
  }
}

export const api = new ApiClient();
