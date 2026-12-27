/**
 * Passive ICANN / RDAP domain registration lookup using rdap.org bootstrap.
 * Never fabricates registration dates; returns explicit "Data unavailable" + reason on failure.
 */
export async function lookupRdap(domain) {
  const start = Date.now();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6500);

    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      signal: controller.signal,
      headers: {
        Accept: 'application/rdap+json, application/json',
        'User-Agent': 'TrustLens-AI-Passive-Scanner/1.0',
      },
    });
    clearTimeout(timer);

    if (!res.ok) {
      return {
        status: 'unavailable',
        reason: `RDAP server returned HTTP ${res.status} (domain may not exist or TLD RDAP unavailable)`,
        durationMs: Date.now() - start,
        registrationDate: 'Data unavailable',
        expiryDate: 'Data unavailable',
        registrar: 'Data unavailable',
        nameservers: [],
        domainAgeDays: null,
        domainAgeLabel: 'Data unavailable',
        domainStatuses: [],
      };
    }

    const data = await res.json();
    const events = Array.isArray(data.events) ? data.events : [];
    const regEvent = events.find((e) => e.eventAction === 'registration');
    const expEvent = events.find((e) => e.eventAction === 'expiration');
    const updEvent = events.find((e) => e.eventAction === 'last changed');

    const registrationDate = regEvent?.eventDate || null;
    const expiryDate = expEvent?.eventDate || null;

    let domainAgeDays = null;
    let domainAgeLabel = 'Data unavailable';
    if (registrationDate) {
      const regMs = Date.parse(registrationDate);
      if (!Number.isNaN(regMs)) {
        domainAgeDays = Math.max(0, Math.floor((Date.now() - regMs) / (1000 * 60 * 60 * 24)));
        if (domainAgeDays < 30) {
          domainAgeLabel = `${domainAgeDays} days (Newly Registered)`;
        } else if (domainAgeDays < 365) {
          domainAgeLabel = `${domainAgeDays} days (${Math.floor(domainAgeDays / 30)} months)`;
        } else {
          domainAgeLabel = `${(domainAgeDays / 365).toFixed(1)} years (${domainAgeDays} days)`;
        }
      }
    }

    const registrar = extractRegistrar(data.entities);
    const nameservers = Array.isArray(data.nameservers)
      ? data.nameservers.map((ns) => ns.ldhName).filter(Boolean)
      : [];

    return {
      status: 'live',
      reason: 'Retrieved live via ICANN/RDAP (rdap.org)',
      durationMs: Date.now() - start,
      registrationDate: registrationDate || 'Data unavailable',
      expiryDate: expiryDate || 'Data unavailable',
      lastUpdated: updEvent?.eventDate || null,
      registrar: registrar || 'Data unavailable',
      nameservers,
      domainAgeDays,
      domainAgeLabel,
      domainStatuses: Array.isArray(data.status) ? data.status : [],
    };
  } catch (err) {
    return {
      status: 'unavailable',
      reason: `RDAP lookup unavailable (${err.name === 'AbortError' ? 'request timed out' : err.message})`,
      durationMs: Date.now() - start,
      registrationDate: 'Data unavailable',
      expiryDate: 'Data unavailable',
      registrar: 'Data unavailable',
      nameservers: [],
      domainAgeDays: null,
      domainAgeLabel: 'Data unavailable',
      domainStatuses: [],
    };
  }
}

function extractRegistrar(entities) {
  if (!Array.isArray(entities)) return null;
  for (const entity of entities) {
    if (Array.isArray(entity.roles) && entity.roles.includes('registrar')) {
      const vcard = entity.vcardArray?.[1];
      if (Array.isArray(vcard)) {
        const fn = vcard.find((item) => item[0] === 'fn');
        if (fn && fn[3]) return String(fn[3]);
      }
      if (entity.handle) return String(entity.handle);
    }
    if (Array.isArray(entity.entities)) {
      const nested = extractRegistrar(entity.entities);
      if (nested) return nested;
    }
  }
  return null;
}
