import axios from "axios";

function normalizeApiBaseUrl(rawUrl: string): string {
  const cleaned = rawUrl.trim().replace(/\/+$/, "");
  return cleaned.endsWith("/api") ? cleaned : `${cleaned}/api`;
}

export const API_BASE_URL = normalizeApiBaseUrl(
  process.env.NEXT_PUBLIC_API_URL || "https://quishtrace.onrender.com/api",
);

const TOKEN_KEY = "quishtrace_token";

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
});

apiClient.interceptors.request.use(
  (config) => {
    if (typeof window !== "undefined") {
      const token = localStorage.getItem(TOKEN_KEY);
      if (token && config.headers) {
        config.headers.Authorization = `Bearer ${token}`;
      }
    }
    return config;
  },
  (error) => Promise.reject(error),
);

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && typeof window !== "undefined") {
      const url = String(error.config?.url || "");
      if (!url.includes("/auth/login") && !url.includes("/auth/register")) {
        clearStoredToken();
        window.dispatchEvent(new CustomEvent("auth:unauthorized"));
      }
    }
    return Promise.reject(error);
  },
);

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string): void {
  if (typeof window === "undefined") return;
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearStoredToken(): void {
  if (typeof window === "undefined") return;
  localStorage.removeItem(TOKEN_KEY);
}

export function extractErrorMessage(error: unknown): string {
  if (axios.isAxiosError(error)) {
    return (
      error.response?.data?.message ||
      error.message ||
      "Something went wrong. Please try again."
    );
  }
  if (error instanceof Error) return error.message;
  return "Something went wrong. Please try again.";
}

export const authApi = {
  register: async (payload: {
    fullname: string;
    username: string;
    email: string;
    password: string;
  }) => {
    const res = await apiClient.post("/auth/register", payload);
    return res.data;
  },
  login: async (payload: { email: string; password: string }) => {
    const res = await apiClient.post("/auth/login", payload);
    return res.data;
  },
  me: async () => {
    const res = await apiClient.get("/auth/me");
    return res.data;
  },
  logout: async () => {
    try {
      await apiClient.post("/auth/logout");
    } finally {
      clearStoredToken();
    }
  },
};

export const dashboardApi = {
  summary: async () => {
    const res = await apiClient.get("/dashboard/summary");
    return res.data;
  },
  integrations: async () => {
    const res = await apiClient.get("/integrations/status");
    return res.data;
  },
};

export const emailApi = {
  list: async (params?: {
    page?: number;
    limit?: number;
    search?: string;
    source?: string;
  }) => {
    const res = await apiClient.get("/emails", { params });
    return res.data;
  },
  getById: async (id: number) => {
    const res = await apiClient.get(`/emails/${id}`);
    return res.data;
  },
  upload: async (file: File) => {
    const formData = new FormData();
    formData.append("file", file);
    const res = await apiClient.post("/emails/upload", formData);
    return res.data;
  },
  importSample: async () => {
    const res = await apiClient.post("/emails/import-sample");
    return res.data;
  },
  attachmentUrl: (emailId: number, attachmentId: number) =>
    `${API_BASE_URL}/emails/${emailId}/attachments/${attachmentId}`,
};

export const authLogApi = {
  list: async (params?: {
    page?: number;
    limit?: number;
    search?: string;
    userId?: string;
    eventType?: string;
    city?: string;
    flaggedOnly?: boolean;
  }) => {
    const res = await apiClient.get("/auth-logs", { params });
    return res.data;
  },
  upload: async (file: File) => {
    const formData = new FormData();
    formData.append("file", file);
    const res = await apiClient.post("/auth-logs/upload", formData);
    return res.data;
  },
  importSample: async () => {
    const res = await apiClient.post("/auth-logs/import-sample");
    return res.data;
  },
};

export const incidentApi = {
  list: async (params?: {
    page?: number;
    limit?: number;
    status?: string;
    severity?: string;
    search?: string;
  }) => {
    const res = await apiClient.get("/incidents", { params });
    return res.data;
  },
  getById: async (id: number) => {
    const res = await apiClient.get(`/incidents/${id}`);
    return res.data;
  },
  update: async (
    id: number,
    payload: { status?: string; severity?: string; analystNotes?: string | null },
  ) => {
    const res = await apiClient.patch(`/incidents/${id}`, payload);
    return res.data;
  },
  toggleAction: async (
    incidentId: number,
    actionId: number,
    isCompleted: boolean,
  ) => {
    const res = await apiClient.patch(
      `/incidents/${incidentId}/actions/${actionId}`,
      { isCompleted },
    );
    return res.data;
  },
  generateMock: async () => {
    const res = await apiClient.post("/incidents/generate-mock");
    return res.data;
  },
  generateReport: async (id: number) => {
    const res = await apiClient.post(`/incidents/${id}/report`);
    return res.data;
  },
};
