import { BACKEND, sessionToken } from "./session-server";

export async function verifyManagedIncident(id: number): Promise<boolean> {
  if (!Number.isSafeInteger(id) || id <= 0) return false;

  const token = await sessionToken();
  if (!token) return false;

  const response = await fetch(
    `${BACKEND}/api/platform/incidents/${id}?mode=actual`,
    {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    }
  );

  return response.ok;
}
