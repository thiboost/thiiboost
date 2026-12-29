export const AFRICAN_SERVICE_PRICE_MULTIPLIER = 10;

const AFRICAN_SERVICE_PATTERN =
  /\b(afriq\w*|africa\w*|cameroun\w*|cameroon\w*|c[oô]te\s*d'?\s*ivoire|ivory\s*coast|s[eé]n[eé]gal\w*|senegal\w*|gabon\w*|congo\w*|kinshasa|brazza\w*|rdc|mali|burkina|b[eé]nin\w*|benin\w*|togo\w*|niger|nigeria\w*|nigerian|ghana\w*|maroc\w*|morocc\w*|alg[eé]ri\w*|algeri\w*|tunisi\w*|kenya\w*|guin[eé]e?\w*|guinea\w*|tchad\w*|chad|madagascar|rwanda|maurice|mauritius|south\s*africa|afrique\s*du\s*sud|angola\w*|tanzani\w*|uganda|ouganda|ethiopi\w*|egypt\w*|[eé]gypt\w*|zambi\w*|zimbabw\w*|mozambiqu\w*|namibi\w*|botswan\w*|malawi|sudan\w*|soudan\w*|liby\w*|somali\w*|mauritani\w*|gambi\w*|burundi|djibouti|comor\w*|seychell\w*|cap[\s-]?vert|cape\s*verde|237|225|221|241|243|242|223|226|229|228)\b|🇨🇲|🇨🇮|🇸🇳|🇬🇦|🇨🇩|🇨🇬|🇲🇱|🇧🇫|🇧🇯|🇹🇬|🇳🇪|🇳🇬|🇬🇭|🇲🇦|🇩🇿|🇹🇳|🇰🇪|🇬🇳|🇹🇩|🇲🇬|🇷🇼|🇲🇺|🇿🇦|🇦🇴|🇹🇿|🇺🇬|🇪🇹|🇪🇬|🇿🇲|🇿🇼|🇲🇿|🇳🇦|🇧🇼|🇲🇼|🇸🇩|🇱🇾|🇸🇴|🇲🇷|🇬🇲|🇧🇮|🇩🇯|🇰🇲|🇸🇨|🇨🇻/i;

export function isAfricanService(service: { name?: string | null; category?: string | null }): boolean {
  const haystack = `${service.name || ''} ${service.category || ''}`;
  return AFRICAN_SERVICE_PATTERN.test(haystack);
}

export function applyAfricanServicePriceMultiplier<
  T extends { name?: string | null; category?: string | null; ratePer1kUSD: number }
>(service: T): T {
  if (!isAfricanService(service)) {
    return service;
  }
  return {
    ...service,
    ratePer1kUSD: Number((service.ratePer1kUSD * AFRICAN_SERVICE_PRICE_MULTIPLIER).toFixed(4)),
  };
}
