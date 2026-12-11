import "server-only";
import { cookies } from "next/headers";
import { createHash } from "crypto";
import path from "path";

export const COOKIE = "cfa_session";
export const BACKEND = (
  process.env.CFA_BACKEND_URL || "http://127.0.0.1:8000"
).replace(/\/+$/, "");

export async function sessionToken() {
  return (await cookies()).get(COOKIE)?.value || "";
}

export async function ownerDirectory() {
  const token = await sessionToken();
  if (!token) return null;

  const response = await fetch(`${BACKEND}/api/auth/session`, {
    headers: { Authorization: `Bearer ${token}` },
    cache: "no-store",
  });

  if (!response.ok) return null;

  const session = await response.json();
  let identity: string;

  if (session.session_type === "user") {
    const account = await fetch(`${BACKEND}/api/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    });

    if (!account.ok) return null;
    const user = await account.json();

    if (typeof user.id !== "string") return null;
    identity = `user:${user.id}`;
  } else if (session.session_type === "guest") {
    identity = `guest:${token}`;
  } else {
    return null;
  }

  const key = createHash("sha256").update(identity).digest("hex");

  return path.join(
    process.cwd(),
    "private_owned_records",
    key
  );
}

export function trustedOrigin(request: Request) {
  const origin = request.headers.get("origin");

  return origin === "http://localhost:3000" ||
    origin === "http://127.0.0.1:3000" ||
    (!!process.env.CFA_PUBLIC_ORIGIN &&
      origin === process.env.CFA_PUBLIC_ORIGIN);
}
