import type { Request } from "express";

export interface RegisterData {
  fullname: string;
  username: string;
  email: string;
  password: string;
}

export interface LoginData {
  email: string;
  password: string;
}

export interface Payload {
  userId: number;
  email: string;
  username: string;
  role: string;
}

export interface AuthRequest extends Request {
  user?: Payload;
  rawBody?: string;
}
