declare const process: {
  env: Record<string, string | undefined>;
};

declare const Buffer: {
  from(input: string, encoding?: BufferEncoding): { toString(encoding: string): string };
};

type BufferEncoding = 'base64' | 'utf8' | 'utf-8';

declare module '*.png' {
  const src: string;
  export default src;
}

declare module '*.svg' {
  const src: string;
  export default src;
}
