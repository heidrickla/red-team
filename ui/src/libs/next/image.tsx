import type { ImgHTMLAttributes } from "react";

// Stands in for next/image outside Next.js: the same props, rendered as a plain img.
type Props = Omit<ImgHTMLAttributes<HTMLImageElement>, "src"> & {
  src: string | { src: string };
  fill?: boolean;
  priority?: boolean;
  quality?: number;
  placeholder?: string;
  blurDataURL?: string;
  unoptimized?: boolean;
};

export default function Image({ src, fill, priority, quality, placeholder, blurDataURL, unoptimized, style, ...rest }: Props) {
  void quality;
  void placeholder;
  void blurDataURL;
  void unoptimized;
  return (
    <img
      src={typeof src === "string" ? src : src.src}
      loading={priority ? "eager" : "lazy"}
      style={fill ? { position: "absolute", inset: 0, width: "100%", height: "100%", ...style } : style}
      {...rest}
    />
  );
}
