import type { Metadata } from "next";
import type { ReactNode } from "react";

export const metadata: Metadata = {
  title: "About and how it works",
  description:
    "Who built ScamSach and how its AI agent checks a message: hiding personal details, planning checks, link reputation, rule-based scoring and a plain-language explanation in English and Hindi.",
  alternates: { canonical: "/about" },
};

export default function AboutLayout({ children }: { children: ReactNode }) {
  return children;
}
