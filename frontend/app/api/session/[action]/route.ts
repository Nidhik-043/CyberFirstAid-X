import { NextResponse } from "next/server";
import { cookies } from "next/headers";
import {
  BACKEND, COOKIE, sessionToken, trustedOrigin
} from "../../../../lib/session-server";

type Context = {
  params: Promise<{ action: string }>;
};

function reply(data: unknown, status = 200) {
  return NextResponse.json(data, {
    status,
    headers: { "Cache-Control": "no-store" },
  });
}

export async function GET(
  request: Request,
  context: Context
) {
  void request;
  const { action } = await context.params;

  if (action !== "status") {
    return reply({ error: "Not found" }, 404);
  }

  const token = await sessionToken();

  if (!token) {
    return reply({ active: false });
  }

  try {
    const response = await fetch(`${BACKEND}/api/auth/session`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    });

    if (!response.ok) {
      return reply({ active: false });
    }

    const data = await response.json();

    let displayName: string | undefined;

    if (data.session_type === "user") {
      const profile = await fetch(`${BACKEND}/api/auth/me`, {
        headers: { Authorization: `Bearer ${token}` },
        cache: "no-store",
      });

      if (!profile.ok) {
        return reply({ active: false });
      }

      const account = await profile.json();

      if (typeof account.display_name === "string") {
        displayName = account.display_name;
      }
    }

    return reply({
      active: true,
      session_type: data.session_type,
      display_name: displayName,
    });
  } catch {
    return reply({ error: "Backend unavailable" }, 503);
  }
}

export async function POST(
  request: Request,
  context: Context
) {
  if (!trustedOrigin(request)) {
    return reply({ error: "Origin rejected" }, 403);
  }

  const { action } = await context.params;

  if (!["login", "register", "guest", "logout"].includes(action)) {
    return reply({ error: "Not found" }, 404);
  }

  try {
    const jar = await cookies();

    if (action === "logout") {
      const token = await sessionToken();

      if (token) {
        const headers = {
          Authorization: `Bearer ${token}`,
        };

        const status = await fetch(`${BACKEND}/api/auth/session`, {
          headers,
          cache: "no-store",
        });

        if (status.ok) {
          const session = await status.json();

          const endpoint = session.session_type === "guest"
            ? "guest/logout"
            : "logout";

          const revoked = await fetch(
            `${BACKEND}/api/auth/${endpoint}`,
            { method: "POST", headers }
          );

          if (!revoked.ok) {
            return reply({ error: "Logout failed. Retry." }, 503);
          }
        } else if (status.status !== 401) {
          return reply({ error: "Session check failed" }, 503);
        }
      }

      jar.delete(COOKIE);
      return reply({ success: true });
    }

    const body = action === "guest"
      ? undefined
      : await request.text();

    const response = await fetch(
      `${BACKEND}/api/auth/${action}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
        cache: "no-store",
      }
    );

    const data = await response.json();

    if (!response.ok) {
      return reply(
        { error: data.detail || "Authentication failed" },
        response.status
      );
    }

    if (action === "register") {
      return reply({ success: true }, 201);
    }

    if (typeof data.access_token !== "string") {
      return reply({ error: "Invalid session response" }, 502);
    }

    jar.set(COOKIE, data.access_token, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.CFA_SECURE_COOKIE === "1",
      path: "/",
      maxAge: Math.max(
        0,
        data.expires_at - Math.floor(Date.now() / 1000)
      ),
    });

    return reply({
      success: true,
      session_type: action === "guest" ? "guest" : "user",
    });
  } catch {
    return reply({ error: "Authentication service unavailable" }, 503);
  }
}
