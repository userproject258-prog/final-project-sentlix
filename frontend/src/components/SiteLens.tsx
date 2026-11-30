"use client";

import { useMemo, useState, type FormEvent } from "react";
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
  found_on?: string | null;
  description?: string | null;
  heading?: string | null;
  content_type?: string | null;
}

interface CrawlResult {
  target: string;
  pages: InventoriedPage[];
  skipped_by_robots: number;
  limit_reached: boolean;
  notice: string | null;
  crawl_id?: string;
  next_batch?: number | null;
  pending_pages?: number;
}

const INVENTORY_PAGE_SIZE = 20;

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

function PageDetails({ page }: { page: InventoriedPage }) {
  const errorSource = hasPageError(page) ? page.found_on : null;
  const metadata = [
    ["Found on", errorSource ? null : page.found_on],
    ["Main heading", page.heading],
    ["Description", page.description],
    ["Content type", page.content_type],
  ].filter(([, value]) => value);

  return (
    <div className="min-w-40 space-y-1 text-xs text-slate-600">
      {page.canonical && <p>Canonical <span className="break-all font-mono text-slate-900">{page.canonical}</span></p>}
      {page.redirect && <p>Redirect to <span className="break-all font-mono text-slate-900">{page.redirect}</span></p>}
      {page.note && <p>{page.note}</p>}
      {errorSource && <p>Found on <span className="break-all font-mono text-slate-900">{errorSource}</span></p>}
      {metadata.length > 0 && (
        <details>
          <summary className="cursor-pointer font-medium text-blue-700">Metadata <span className="sr-only">for {page.path}</span></summary>
          <dl className="mt-2 space-y-1.5">
            {metadata.map(([label, value]) => (
              <div key={label}>
                <dt className="font-medium text-slate-700">{label}</dt>
                <dd className="break-words text-slate-900">{value}</dd>
              </div>
            ))}
          </dl>
        </details>
      )}
      {!page.canonical && !page.redirect && !page.note && !errorSource && metadata.length === 0 && "—"}
    </div>
  );
}

function CrawlError({ message }: { message: string }) {
  return (
    <div role="alert" className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800">
      <AlertCircle aria-hidden="true" className="h-4 w-4 shrink-0" />
      <p>{message}</p>
    </div>
  );
}

export function SiteLens({ onObservationsUpdated }: { onObservationsUpdated?: () => void }) {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState<"start" | "continue" | null>(null);
  const [result, setResult] = useState<CrawlResult | null>(null);
  const [error, setError] = useState<{ action: "start" | "continue"; message: string } | null>(null);
  const [pageIndex, setPageIndex] = useState(0);
  const [errorsOnly, setErrorsOnly] = useState(false);

  async function requestBatch(continuation?: { id: string; batch: number }) {
    if (loading) return;
    const action = continuation ? "continue" : "start";
    setLoading(action);
    setError(null);

    try {
      const endpoint = `${API_URL}/api/devsecops/site-lens`;
      const response = await apiFetch(continuation ? `${endpoint}/${encodeURIComponent(continuation.id)}/continue` : endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(continuation ? { batch: continuation.batch } : { url: url.trim() }),
      });

      if (!response.ok) {
        const data = await response.json().catch(() => null);
        const fallback = response.status === 422 && !continuation
          ? "Enter a valid website URL."
          : "Could not complete this batch. Try again.";
        setError({ action, message: typeof data?.detail === "string" ? data.detail : fallback });
        return;
      }

      const data = (await response.json()) as CrawlResult;
      if (!Array.isArray(data?.pages) || (continuation && data.crawl_id !== continuation.id)) {
        throw new Error("Invalid SiteLens response");
      }
      if (data.pages.some((page) => page.found_on && (page.status === 404 || page.status === 410))) {
        onObservationsUpdated?.();
      }
      if (!continuation) {
        setResult(data);
        setPageIndex(0);
        setErrorsOnly(false);
      } else {
        setResult((previous) => previous && previous.crawl_id === continuation.id && previous.next_batch === continuation.batch
          ? { ...data, pages: [...previous.pages, ...data.pages] }
          : previous);
      }
    } catch {
      setError({ action, message: "Could not load SiteLens results. Try again." });
    } finally {
      setLoading(null);
    }
  }

  function runCrawl(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void requestBatch();
  }

  const { deepestPage, failedPages, brokenLinks, redirects } = useMemo(() => {
    let deepestPage: InventoriedPage | null = null;
    let brokenLinks = 0;
    let redirects = 0;
    const failedPages: InventoriedPage[] = [];

    for (const page of result?.pages ?? []) {
      if (!deepestPage || page.depth > deepestPage.depth) deepestPage = page;
      if (hasPageError(page)) failedPages.push(page);
      if (page.status === 404 || page.status === 410) brokenLinks++;
      if (page.status === 301 || page.status === 302 || page.status === 303 || page.status === 307 || page.status === 308) redirects++;
    }

    return { deepestPage, failedPages, brokenLinks, redirects };
  }, [result]);

  const displayedPages = errorsOnly ? failedPages : result?.pages ?? [];
  const visibleStart = pageIndex * INVENTORY_PAGE_SIZE;
  const visibleEnd = Math.min(visibleStart + INVENTORY_PAGE_SIZE, displayedPages.length);
  const continuation = result?.crawl_id && typeof result.next_batch === "number"
    ? { id: result.crawl_id, batch: result.next_batch }
    : undefined;
  const crawlNotice = result?.notice ?? (result?.limit_reached && !continuation ? "The inventory may be partial." : null);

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
                disabled={loading !== null}
                required
                className="w-full rounded-md border border-slate-300 bg-white py-2.5 pl-9 pr-3.5 text-sm font-mono text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/15 disabled:bg-slate-50 disabled:text-slate-500"
              />
            </div>
            <button
              type="submit"
              disabled={loading !== null}
              className="inline-flex items-center justify-center gap-2 rounded-md bg-blue-700 px-4 py-2.5 text-xs font-semibold text-white hover:bg-blue-800 disabled:opacity-60"
            >
              {loading === "start" && <LoaderCircle aria-hidden="true" className="h-4 w-4 animate-spin" />}
              {loading === "start" ? "Crawling pages…" : "Start crawl"}
            </button>
          </div>
          <p id="site-lens-scope" className="text-xs text-slate-600">
            Use a website you have permission to review. SiteLens follows same-origin links and respects robots.txt. Continue in batches until the queue is empty.
          </p>
        </form>
      </HoverCard>

      <div role="status" className="sr-only">
        {loading ? "SiteLens crawl in progress." : result && `${result.pages.length} URLs checked.${continuation ? " More pages are available to crawl." : ""}`}
      </div>

      {error?.action === "start" && <CrawlError message={error.message} />}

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
                <dd className="font-mono font-semibold text-slate-900">{failedPages.length}</dd>
              </div>
              <div className="flex items-baseline gap-1.5">
                <dt className="text-slate-600">Skipped by robots.txt</dt>
                <dd className="font-mono font-semibold text-slate-900">{result.skipped_by_robots}</dd>
              </div>
            </dl>
            {failedPages.length > 0 && (
              <label className="inline-flex items-center gap-2 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={errorsOnly}
                  onChange={(event) => {
                    setErrorsOnly(event.target.checked);
                    setPageIndex(0);
                  }}
                  className="accent-blue-700"
                />
                Show only URLs with errors
              </label>
            )}
          </div>

          {result.pages.length === 0 ? (
            <p className="px-5 py-8 text-center text-xs text-slate-600">No pages were checked.</p>
          ) : (
            <DataTable
              data={displayedPages.slice(visibleStart, visibleEnd)}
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
                { header: "Page details", accessor: (page) => <PageDetails page={page} /> },
              ]}
            />
          )}
          {displayedPages.length > INVENTORY_PAGE_SIZE && (
            <nav aria-label="Page inventory pagination" className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-xs text-slate-600">
              <p>{visibleStart + 1}–{visibleEnd} of {displayedPages.length} URLs</p>
              <div className="flex gap-2">
                <button type="button" onClick={() => setPageIndex(pageIndex - 1)} disabled={pageIndex === 0} className="rounded-md border border-slate-300 px-3 py-1.5 font-medium hover:bg-slate-50 disabled:opacity-50">
                  Previous
                </button>
                <button type="button" onClick={() => setPageIndex(pageIndex + 1)} disabled={visibleEnd >= displayedPages.length} className="rounded-md border border-slate-300 px-3 py-1.5 font-medium hover:bg-slate-50 disabled:opacity-50">
                  Next
                </button>
              </div>
            </nav>
          )}
        </HoverCard>
      )}

      {result && (deepestPage || crawlNotice || continuation) && (
        <HoverCard accent="blue" ariaLabelledBy="site-lens-summary-title">
          <div className="space-y-3 p-5">
            <h3 id="site-lens-summary-title" className="text-sm font-semibold text-slate-900">Crawl summary</h3>
            {deepestPage && (
              <dl className="grid gap-3 text-xs sm:grid-cols-3">
                <div>
                  <dt className="text-slate-600">Deepest link level</dt>
                  <dd className="mt-1 break-all font-mono font-semibold text-slate-900">{deepestPage.depth} · {deepestPage.path}</dd>
                </div>
                <div>
                  <dt className="text-slate-600">Missing pages (404 or 410)</dt>
                  <dd className="mt-1 font-mono font-semibold text-slate-900">{brokenLinks}</dd>
                </div>
                <div>
                  <dt className="text-slate-600">Redirects</dt>
                  <dd className="mt-1 font-mono font-semibold text-slate-900">{redirects}</dd>
                </div>
              </dl>
            )}
            {crawlNotice && <p className="text-xs text-amber-800">{crawlNotice}</p>}
            {!continuation && !crawlNotice && <p className="text-xs text-slate-600">Crawl complete. All queued URLs were processed.</p>}
            {continuation && (
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-3">
                <p className="text-xs text-slate-600">{result.pending_pages ?? 0} discovered URLs awaiting review</p>
                <button
                  type="button"
                  onClick={() => void requestBatch(continuation)}
                  disabled={loading !== null}
                  className="inline-flex items-center gap-2 rounded-md bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 disabled:opacity-60"
                >
                  {loading === "continue" && <LoaderCircle aria-hidden="true" className="h-4 w-4 animate-spin" />}
                  {loading === "continue" ? "Crawling pages…" : "Continue crawl"}
                </button>
              </div>
            )}
            {error?.action === "continue" && <CrawlError message={error.message} />}
          </div>
        </HoverCard>
      )}
    </div>
  );
}
