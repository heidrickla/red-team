import type { AnchorHTMLAttributes } from "react";

// Stands in for next/link outside Next.js: a plain anchor with the same href.
type Props = Omit<AnchorHTMLAttributes<HTMLAnchorElement>, "href"> & {
  href: string | { pathname: string };
  prefetch?: boolean;
  replace?: boolean;
  scroll?: boolean;
};

export default function Link({ href, prefetch, replace, scroll, ...rest }: Props) {
  void prefetch;
  void replace;
  void scroll;
  return <a href={typeof href === "string" ? href : href.pathname} {...rest} />;
}
