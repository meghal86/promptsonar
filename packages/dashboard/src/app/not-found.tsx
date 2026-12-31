import Link from "next/link";

export const metadata = { title: "Page not found" };

export default function NotFound() {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-4 bg-[#FAF9F6] px-5 text-center text-[#1C1917]">
      <h1 className="text-3xl font-black tracking-tight">This page does not exist</h1>
      <p className="max-w-md text-[15px] leading-relaxed text-[#57534E]">
        The link may be incomplete. If it was an X-ray card, copy the whole link again, or make a new card with{" "}
        <code className="whitespace-nowrap font-mono text-[14px]">npx xray-my-agent</code>.
      </p>
      <div className="flex flex-wrap justify-center gap-3">
        <Link href="/" className="inline-flex min-h-[44px] items-center rounded-xl bg-slate-900 px-5 text-[15px] font-bold text-white">Check a skill</Link>
        <Link href="/x" className="inline-flex min-h-[44px] items-center rounded-xl border border-[#E4E3DE] bg-white px-5 text-[15px] font-bold">About X-ray cards</Link>
      </div>
    </main>
  );
}
