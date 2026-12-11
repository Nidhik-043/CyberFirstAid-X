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
    "emergency", "recovery", "phishing", "threats", "ransomware"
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

  const ransomwareRequest = segments[0] === "ransomware";

  if (ransomwareRequest) {
    const standard = segments.length === 2 && (
      (segments[1] === "guidance" && request.method === "GET") ||
      (["simulate", "analyse-file", "recover"].includes(segments[1]) &&
        request.method === "POST")
    );

    const live = segments[1] === "live" && (
      (segments.length === 3 && (
        (segments[2] === "status" && request.method === "GET") ||
        (["start", "stop"].includes(segments[2]) &&
          request.method === "POST")
      )) ||
      (segments.length === 4 &&
        segments[2] === "test" &&
        ["normal", "suspicious"].includes(segments[3]) &&
        request.method === "POST")
    );

    const allowed = standard || live;

    if (!allowed) {
      return NextResponse.json(
        { detail: "Unknown ransomware endpoint" },
        { status: 404 }
      );
    }
  }

  const scannerRequest = segments[0] === "threats";

  if (scannerRequest) {
    const allowed =
      segments.length === 2 &&
      (
        (segments[1] === "health" && request.method === "GET") ||
        (
          ["url", "email", "file"].includes(segments[1]) &&
          request.method === "POST"
        )
      );

    if (!allowed) {
      return NextResponse.json(
        { detail: "Unknown scanner endpoint" },
        { status: 404 }
      );
    }
  }

  const token = await sessionToken();

  if ((ransomwareRequest || (scannerRequest && mutation)) && !token) {
    return NextResponse.json(
      { detail: "authentication_required" },
      { status: 401, headers: { "Cache-Control": "no-store" } }
    );
  }
  const headers = new Headers();

  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const contentType = request.headers.get("content-type");
  if (contentType) headers.set("Content-Type", contentType);

  if (scannerRequest && segments[1] === "file") {
    const filename = request.headers.get("x-filename");

    if (!filename || filename.length > 255) {
      return NextResponse.json(
        { detail: "A valid filename is required." },
        { status: 400 }
      );
    }

    headers.set("X-Filename", filename);
  }

  if (mutation) {
    headers.set("Origin", "http://localhost:3000");
    headers.set("X-CFA-Local-Action", "1");
  }

  const query = new URL(request.url).search;
  const url = `${BACKEND}/api/${segments.map(encodeURIComponent).join("/")}${query}`;

  try {
    let body: ArrayBuffer | undefined;

    if (mutation && (scannerRequest || ransomwareRequest)) {
      const limit =
        ["file", "analyse-file"].includes(segments[1]) ? 10 * 1024 * 1024 : 2 * 1024 * 1024;

      const declared = request.headers.get("content-length");

      if (
        declared !== null &&
        (!/^\d+$/.test(declared) || Number(declared) > limit)
      ) {
        return NextResponse.json(
          { detail: "Invalid or oversized scanner request." },
          { status: 413 }
        );
      }

      const reader = request.body?.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;

      if (reader) {
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;

            total += value.byteLength;

            if (total > limit) {
              await reader.cancel();

              return NextResponse.json(
                { detail: "Scanner request exceeds the size limit." },
                { status: 413 }
              );
            }

            chunks.push(value);
          }
        } finally {
          reader.releaseLock();
        }
      }

      const combined = new Uint8Array(total);
      let offset = 0;

      for (const chunk of chunks) {
        combined.set(chunk, offset);
        offset += chunk.byteLength;
      }

      body = combined.buffer;
    } else if (mutation) {
      body = await request.arrayBuffer();
    }

    const response = await fetch(url, {
      method: request.method,
      headers,
      body,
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
