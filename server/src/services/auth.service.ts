import bcrypt from "bcrypt";
import { prisma } from "../config/db";
import type { LoginData, Payload, RegisterData } from "../schemas/auth.schema";
import { generateAccessToken } from "../middlewares/jwt.middleware";
import { hashToken } from "../utils/hash";

export async function registerAnalyst(data: RegisterData) {
  const normalizedEmail = data.email.toLowerCase();
  const normalizedUsername = data.username.toLowerCase();

  const existing = await prisma.analystUser.findFirst({
    where: {
      OR: [{ email: normalizedEmail }, { username: normalizedUsername }],
    },
    select: { email: true, username: true },
  });

  if (existing) {
    const error = new Error(
      existing.email === normalizedEmail
        ? "An account with this email already exists"
        : "This username is already taken",
    ) as Error & { statusCode?: number };
    error.statusCode = 409;
    throw error;
  }

  const hashedPassword = await bcrypt.hash(data.password, 12);

  const user = await prisma.analystUser.create({
    data: {
      fullname: data.fullname,
      username: normalizedUsername,
      email: normalizedEmail,
      password: hashedPassword,
      role: "ANALYST",
    },
    select: {
      id: true,
      fullname: true,
      username: true,
      email: true,
      role: true,
      createdAt: true,
    },
  });

  const payload: Payload = {
    userId: user.id,
    email: user.email,
    username: user.username,
    role: user.role,
  };

  const token = generateAccessToken(payload);
  await prisma.analystUser.update({
    where: { id: user.id },
    data: { accessToken: hashToken(token) },
  });

  return { ...user, token };
}

export async function loginAnalyst(data: LoginData) {
  const user = await prisma.analystUser.findUnique({
    where: { email: data.email.toLowerCase() },
  });

  if (!user) {
    const error = new Error("Invalid email or password") as Error & {
      statusCode?: number;
    };
    error.statusCode = 401;
    throw error;
  }

  const isPasswordValid = await bcrypt.compare(data.password, user.password);
  if (!isPasswordValid) {
    const error = new Error("Invalid email or password") as Error & {
      statusCode?: number;
    };
    error.statusCode = 401;
    throw error;
  }

  const payload: Payload = {
    userId: user.id,
    email: user.email,
    username: user.username,
    role: user.role,
  };

  const token = generateAccessToken(payload);
  await prisma.analystUser.update({
    where: { id: user.id },
    data: { accessToken: hashToken(token) },
  });

  return {
    id: user.id,
    fullname: user.fullname,
    username: user.username,
    email: user.email,
    role: user.role,
    token,
  };
}

export async function getAnalystProfile(userId?: number) {
  if (!userId) {
    const error = new Error("User identifier is required") as Error & {
      statusCode?: number;
    };
    error.statusCode = 401;
    throw error;
  }

  const user = await prisma.analystUser.findUnique({
    where: { id: userId },
    select: {
      id: true,
      fullname: true,
      username: true,
      email: true,
      role: true,
      createdAt: true,
    },
  });

  if (!user) {
    const error = new Error("Analyst user not found") as Error & {
      statusCode?: number;
    };
    error.statusCode = 404;
    throw error;
  }

  return user;
}

export async function logoutAnalyst(userId?: number) {
  if (!userId) return;

  await prisma.analystUser.update({
    where: { id: userId },
    data: { accessToken: null },
  });
}
