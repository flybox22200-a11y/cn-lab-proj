import type { Metadata } from "next";
import "./globals.css";
export const metadata: Metadata = { title: "TrafficLens · Network observability", description: "Local network traffic analysis, packet inspection and diagnostics." };
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
