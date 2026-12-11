import { NextResponse } from "next/server";
import {
  BACKEND, sessionToken, trustedOrigin
} from "../../../../lib/session-server";

type Context = {
  params: Promise<{ segments: string[] }>;
};

async function forward(request: Request, context: Context) {
  const { segments } = await context.params;

  const permitted = [
    "platform", "assessment", "incidents",
    "emergency", "recovery", "phishing"
  ];

  if (
    !permitted.includes(segments[0]) ||
    segments.some(
      segment => !/^[A-Za-z0-9_.-]+$/.test(segment) ||
        segment === "." || segment === ".."
    )
  ) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  const mutation = !["GET", "HEAD"].includes(request.method);

  if (mutation && !trustedOrigin(request)) {
    return NextResponse.json(
      { error: "Origin rejected" },
      { status: 403 }
    );
  }

  const token = await sessionToken();
  const headers = new Headers();

  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const contentType = request.headers.get("content-type");
  if (contentType) headers.set("Content-Type", contentType);

  if (mutation) {
    headers.set("Origin", "http://localhost:3000");
    headers.set("X-CFA-Local-Action", "1");
  }

  const query = new URL(request.url).search;
  const url = `${BACKEND}/api/${segments.map(encodeURIComponent).join("/")}${query}`;

  try {
    const response = await fetch(url, {
      method: request.method,
      headers,
      body: mutation ? await request.arrayBuffer() : undefined,
      cache: "no-store",
      redirect: "error",
    });

    const resultHeaders = new Headers({
      "Cache-Control": "no-store",
    });

    for (const key of ["content-type", "content-disposition"]) {
      const value = response.headers.get(key);
      if (value) resultHeaders.set(key, value);
    }

    return new Response(response.body, {
      status: response.status,
      headers: resultHeaders,
    });
  } catch {
    return NextResponse.json(
      { detail: "Backend unavailable" },
      { status: 503 }
    );
  }
}

export const GET = forward;
export const POST = forward;
export const PUT = forward;
export const PATCH = forward;
export const DELETE = forward;
