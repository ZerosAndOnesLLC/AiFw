/** Shapes returned by the DNS blocklist API. */

export interface LookupResult {
  domain: string;
  lists: { id: number; name: string; category: string }[];
  custom_block: string | null;
  whitelisted: string | null;
  blocked: boolean;
}

export interface Preset {
  id: string;
  name: string;
  description: string;
  sources: string[];
}
