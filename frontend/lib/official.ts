// The guide links only to official government sites and to the 1930 helpline.
// This check keeps it that way even if someone edits the guide text later:
// anything else is shown as plain text, never as a link.
const OFFICIAL_SUFFIXES = [".gov.in", ".nic.in"];

export const PROJECT_REPO = "https://github.com/apurvaraj9/scamsach";

export function isOfficialLink(href: string): boolean {
  if (href === "tel:1930") return true;
  try {
    const url = new URL(href);
    return url.protocol === "https:" && OFFICIAL_SUFFIXES.some((s) => url.hostname.endsWith(s));
  } catch {
    return false;
  }
}
