import { useEffect, useMemo, useState } from "react";

export function navigateTo(href: string, replace = false): void {
  if (href.startsWith("#")) {
    const el = document.querySelector(href);
    el?.scrollIntoView({ behavior: "smooth" });
    return;
  }
  if (replace) {
    window.history.replaceState({}, "", href);
  } else {
    window.history.pushState({}, "", href);
  }
  window.dispatchEvent(new PopStateEvent("popstate"));
  window.scrollTo({ top: 0, behavior: "instant" });
}

function useLocationSnapshot() {
  const [loc, setLoc] = useState(() => ({
    pathname: window.location.pathname,
    search: window.location.search,
  }));

  useEffect(() => {
    const sync = () => {
      setLoc({
        pathname: window.location.pathname,
        search: window.location.search,
      });
    };
    window.addEventListener("popstate", sync);
    return () => window.removeEventListener("popstate", sync);
  }, []);

  return loc;
}

export function usePathname(): string {
  return useLocationSnapshot().pathname;
}

export function useSearchParams(): URLSearchParams {
  const { search } = useLocationSnapshot();
  return useMemo(() => new URLSearchParams(search), [search]);
}

export function useParams<T extends Record<string, string> = Record<string, string>>(): T {
  const pathname = usePathname();
  return useMemo(() => {
    const params: Record<string, string> = {};
    const tMatch = pathname.match(/^\/t\/([^/]+)/);
    if (tMatch) {
      params.tenant = decodeURIComponent(tMatch[1]);
    }
    const approveMatch = pathname.match(/^\/approve\/([^/]+)/);
    if (approveMatch) {
      params.id = decodeURIComponent(approveMatch[1]);
    }
    return params as T;
  }, [pathname]);
}

export function useRouter() {
  return useMemo(
    () => ({
      push: (href: string) => navigateTo(href, false),
      replace: (href: string) => navigateTo(href, true),
      back: () => window.history.back(),
      refresh: () => window.dispatchEvent(new PopStateEvent("popstate")),
    }),
    []
  );
}
