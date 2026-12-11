import { redirect } from "next/navigation";

type Query = Record<string, string | string[] | undefined>;

export default async function CompatibilityPage({
  searchParams,
}: {
  searchParams: Promise<Query>;
}) {
  const values = await searchParams;
  const query = new URLSearchParams();

  for (const [key, value] of Object.entries(values)) {
    if (Array.isArray(value)) {
      for (const item of value) {
        query.append(key, item);
      }
    } else if (typeof value === "string") {
      query.append(key, value);
    }
  }

  const suffix = query.toString();

  redirect(
    "/recovery-centre" +
      (suffix ? `?${suffix}` : "") +
      "#recovery-checklist"
  );
}
