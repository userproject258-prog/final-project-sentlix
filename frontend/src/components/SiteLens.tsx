"use client";

import { useState, type FormEvent } from "react";
import { AlertCircle, Globe, LoaderCircle } from "lucide-react";
import { DataTable } from "@/components/ui/DataTable";
import { HoverCard } from "@/components/ui/HoverCard";
import { API_URL, apiFetch } from "@/lib/api";

interface InventoriedPage {
  path: string;
  status: number | null;
  title: string | null;
  language: string | null;
  canonical: string | null;
  depth: number;
  links: number;
  redirect: string | null;
  note: string | null;
}

interface CrawlResult {
  target: string;
  pages: InventoriedPage[];
  skipped_by_robots: number;
  limit_reached: boolean;
  notice: string | null;
}

function hasPageError({ status }: InventoriedPage) {
  return status === null || status >= 400;
}

function PageStatus({ page }: { page: InventoriedPage }) {
  const color = hasPageError(page)
    ? "bg-red-50 text-red-800"
    : page.status !== null && page.status >= 300
      ? "bg-amber-50 text-amber-800"
      : "bg-emerald-50 text-emerald-800";

  return (
    <span className={`inline-flex whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ${color}`}>
      {page.status ?? "No response"}
    </span>
  );
}

export function SiteLens() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<CrawlResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function runCrawl(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setResult(null);
    setError(null);

    try {
      const response = await apiFetch(`${API_URL}/api/devsecops/site-lens`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url.trim() }),
      });

      if (!response.ok) {
        const data = await response.json().catch(() => null);
        const fallback = response.status === 422 ? "Enter a valid website URL." : "Could not complete the crawl. Try again.";
        setError(typeof data?.detail === "string" ? data.detail : fallback);
        return;
      }

      const data = (await response.json()) as CrawlResult;
      if (!Array.isArray(data?.pages)) throw new Error("Invalid SiteLens response");
      setResult(data);
    } catch {
      setError("Could not load SiteLens results. Try again.");
    } finally {
      setLoading(false);
    }
  }

  const crawlNotice = result?.notice ?? (result?.limit_reached ? "The crawl reached its limit. The inventory may be partial." : null);

  return (
    <div className="space-y-5">
      <HoverCard accent="blue" ariaLabelledBy="site-lens-title">
        <div className="border-b border-border px-5 py-3.5">
          <h2 id="site-lens-title" className="text-sm font-semibold text-slate-900">SiteLens</h2>
          <p className="mt-1 text-xs text-slate-600">
            Crawl public pages linked from your starting URL to review site structure, redirects, and page metadata.
          </p>
        </div>

        <form onSubmit={runCrawl} className="space-y-2 p-5">
          <label htmlFor="site-lens-url" className="block text-xs font-semibold text-slate-700">Starting URL</label>
          <div className="flex flex-col gap-2 sm:flex-row">
            <div className="relative flex-1">
              <Globe aria-hidden="true" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <input
                id="site-lens-url"
                type="url"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                placeholder="https://www.example.com/"
                autoComplete="url"
                spellCheck={false}
                aria-describedby="site-lens-scope"
                disabled={loading}
                required
                className="w-full rounded-md border border-slate-300 bg-white py-2.5 pl-9 pr-3.5 text-sm font-mono text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/15 disabled:bg-slate-50 disabled:text-slate-500"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center justify-center gap-2 rounded-md bg-blue-700 px-4 py-2.5 text-xs font-semibold text-white hover:bg-blue-800 disabled:opacity-60"
            >
              {loading && <LoaderCircle aria-hidden="true" className="h-4 w-4 animate-spin" />}
              {loading ? "Crawling pages…" : "Start crawl"}
            </button>
          </div>
          <p id="site-lens-scope" className="text-xs text-slate-600">
            Use a website you have permission to review. SiteLens follows links within the same origin and respects robots.txt.
          </p>
        </form>
      </HoverCard>

      <div role="status" className="sr-only">
        {loading ? "SiteLens crawl in progress." : result && `Crawl complete. ${result.pages.length} URLs checked.`}
      </div>

      {error && (
        <div role="alert" className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800">
          <AlertCircle aria-hidden="true" className="h-4 w-4 shrink-0" />
          <p>{error}</p>
        </div>
      )}

      {result && (
        <HoverCard accent="indigo" ariaLabelledBy="site-lens-inventory-title">
          <div className="space-y-3 border-b border-border px-5 py-3.5">
            <div>
              <h3 id="site-lens-inventory-title" className="text-sm font-semibold text-slate-900">Page inventory</h3>
              <p className="mt-1 break-all font-mono text-xs text-slate-600">{result.target}</p>
            </div>
            <dl className="flex flex-wrap gap-x-6 gap-y-2 text-xs">
              <div className="flex items-baseline gap-1.5">
                <dt className="text-slate-600">URLs checked</dt>
                <dd className="font-mono font-semibold text-slate-900">{result.pages.length}</dd>
              </div>
              <div className="flex items-baseline gap-1.5">
                <dt className="text-slate-600">URLs with errors</dt>
                <dd className="font-mono font-semibold text-slate-900">{result.pages.filter(hasPageError).length}</dd>
              </div>
              <div className="flex items-baseline gap-1.5">
                <dt className="text-slate-600">Skipped by robots.txt</dt>
                <dd className="font-mono font-semibold text-slate-900">{result.skipped_by_robots}</dd>
              </div>
            </dl>
            {crawlNotice && <p className="text-xs text-amber-800">{crawlNotice}</p>}
          </div>

          {result.pages.length === 0 ? (
            <p className="px-5 py-8 text-center text-xs text-slate-600">No pages were checked.</p>
          ) : (
            <DataTable
              data={result.pages}
              keyExtractor={(page) => page.path}
              columns={[
                {
                  header: "Page",
                  accessor: (page) => (
                    <div className="min-w-32 space-y-1">
                      <p className="break-all font-mono text-xs text-slate-900">{page.path}</p>
                      {page.title && <p className="break-words text-xs text-slate-600">{page.title}</p>}
                    </div>
                  ),
                },
                { header: "HTTP", accessor: (page) => <PageStatus page={page} /> },
                { header: "Depth", accessor: "depth", className: "tabular-nums" },
                { header: "Internal links", accessor: "links", className: "tabular-nums" },
                { header: "Language", accessor: (page) => page.language ?? "—" },
                {
                  header: "Canonical, redirect and notes",
                  accessor: (page) => (
                    <div className="min-w-40 space-y-1 text-xs text-slate-600">
                      {page.canonical && <p>Canonical <span className="break-all font-mono text-slate-900">{page.canonical}</span></p>}
                      {page.redirect && <p>Redirect to <span className="break-all font-mono text-slate-900">{page.redirect}</span></p>}
                      {page.note && <p>{page.note}</p>}
                      {!page.canonical && !page.redirect && !page.note && "—"}
                    </div>
                  ),
                },
              ]}
            />
          )}
        </HoverCard>
      )}
    </div>
  );
}
