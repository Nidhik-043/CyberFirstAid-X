import { ownerDirectory } from "../../../../lib/session-server";
import { NextResponse } from "next/server";
import { readFile } from "fs/promises";
import path from "path";

export async function GET(request: Request) {
  const ownerRoot = await ownerDirectory();

  if (!ownerRoot) {
    return NextResponse.json(
      { error: "Authentication required" },
      { status: 401 }
    );
  }

  void request;

  try {
    const logPath = path.join(
      ownerRoot,
      "private_evidence",
      "logs",
      "audit.jsonl"
    );

    const content = await readFile(logPath, "utf8");

    const events = content
      .split(/\r?\n/)
      .filter(Boolean)
      .map((line) => JSON.parse(line))
      .reverse();

    return NextResponse.json({
      totalEvents: events.length,
      events,
    });
  } catch {
    return NextResponse.json({
      totalEvents: 0,
      events: [],
    });
  }
}
