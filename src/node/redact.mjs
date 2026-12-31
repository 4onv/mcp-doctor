
/** Remove credentials from server URLs and error messages. */

const HTTP = /^https?:\/\//i;
const PREFIX = /^(?:[A-Za-z][A-Za-z0-9+.-]*:)?[/\\]+/;
const BARE_SCHEME = /^(?:https?|ftp|wss?):/i;

function first(value, chars, start = 0) {
	for (let i = start; i < value.length; i++) {
		if (chars.includes(value[i])) return i;
	}
	return value.length;
}

export function isStandardHttpUrl(url) {
	const match = HTTP.exec(url);
	if (!match) return false;
	for (let i = 0; i < url.length; i++) {
		const code = url.charCodeAt(i);
		if (code <= 32 || code === 127 || url[i] === '\\') return false;
	}
	const rest = url.slice(match[0].length);
	const authority = rest.slice(0, first(rest, '/?#'));
	const at = authority.lastIndexOf('@');
	const hostport = at >= 0 ? authority.slice(at + 1) : authority;
	let port = '';
	if (hostport.startsWith('[')) {
		const end = hostport.indexOf(']');
		if (end < 0) return false;
		const host = hostport.slice(1, end);
		const tail = hostport.slice(end + 1);
		if (!/^[0-9A-Fa-f:.]+$/.test(host)) return false;
		if (tail && !tail.startsWith(':')) return false;
		port = tail ? tail.slice(1) : '';
	} else {
		const colon = hostport.indexOf(':');
		const host = colon >= 0 ? hostport.slice(0, colon) : hostport;
		if (!host || host.includes('[') || host.includes(']')) return false;
		port = colon >= 0 ? hostport.slice(colon + 1) : '';
	}
	if (port && (!/^[0-9]+$/.test(port) || Number(port) > 65535)) return false;
	return true;
}

export function splitSecrets(url) {
	const secrets = [];
	const value = url.trim();
	if (value.toLowerCase().startsWith('data:')) {
		if (value.length > 5) secrets.push(value.slice(5));
		return [value.slice(0, 5) + '***', secrets];
	}

	let prefix = '';
	let rest = value;
	const standard = HTTP.exec(value);
	const match = standard || PREFIX.exec(value) || BARE_SCHEME.exec(value);
	if (match) {
		prefix = match[0];
		rest = value.slice(prefix.length);
	}

	let at = -1;
	if (standard) {
		const authorityEnd = first(rest, '/?#\\');
		const authority = rest.slice(0, authorityEnd);
		at = authority.lastIndexOf('@');
		if (at < 0) {
			const last = rest.lastIndexOf('@');
			if (last >= 0) {
				const emptyStart = authority === '' || rest.startsWith('/') || rest.startsWith('\\');
				const badPort =
					authority.includes(':') &&
					!authority.startsWith('[') &&
					!/^[0-9]*$/.test(authority.slice(authority.lastIndexOf(':') + 1));
				if (emptyStart || badPort) at = last;
			}
		}
	} else {
		at = rest.lastIndexOf('@');
	}

	let redactedUser = '';
	if (at >= 0) {
		const userinfo = rest.slice(0, at);
		rest = rest.slice(at + 1);
		const colon = userinfo.indexOf(':');
		const user = colon >= 0 ? userinfo.slice(0, colon) : userinfo;
		const password = colon >= 0 ? userinfo.slice(colon + 1) : '';
		if (userinfo) secrets.push(userinfo);
		if (user) secrets.push(user);
		if (password) {
			secrets.push(password);
			redactedUser = '***:***@';
		} else {
			redactedUser = '***@';
		}
	}

	const cut = first(rest, '?#');
	const base = rest.slice(0, cut);
	const suffix = rest.slice(cut);
	let redactedSuffix = '';
	if (suffix) {
		const hash = suffix.indexOf('#');
		const queryPart = hash >= 0 ? suffix.slice(0, hash) : suffix;
		const fragmentPart = hash >= 0 ? suffix.slice(hash) : '';
		if (queryPart) {
			const query = queryPart.slice(1);
			if (query) {
				secrets.push(query);
				for (const pair of query.split(/[&;]/)) {
					if (pair) secrets.push(pair);
					const eq = pair.indexOf('=');
					if (eq >= 0 && pair.slice(eq + 1)) secrets.push(pair.slice(eq + 1));
				}
			}
			redactedSuffix += query ? '?***' : '?';
		}
		if (fragmentPart) {
			const fragment = fragmentPart.slice(1);
			if (fragment) secrets.push(fragment);
			redactedSuffix += fragment ? '#***' : '#';
		}
	}
	return [prefix + redactedUser + base + redactedSuffix, secrets];
}

export function hasUserinfo(url) {
	const match = HTTP.exec(url);
	if (!match) return false;
	const rest = url.slice(match[0].length);
	return rest.slice(0, first(rest, '/?#')).includes('@');
}

export function redactUrl(url) {
	return splitSecrets(url)[0];
}

function encode(value, plus = false) {
	let result = '';
	const bytes = Buffer.from(value, 'utf8');
	for (const byte of bytes) {
		const ch = String.fromCharCode(byte);
		if (/^[A-Za-z0-9_.~-]$/.test(ch)) result += ch;
		else if (plus && ch === ' ') result += '+';
		else result += '%' + byte.toString(16).toUpperCase().padStart(2, '0');
	}
	return result;
}

function decode(value) {
	const parts = [];
	let last = 0;
	const re = /%[0-9A-Fa-f]{2}/g;
	let m;
	while ((m = re.exec(value)) !== null) {
		parts.push(Buffer.from(value.slice(last, m.index), 'utf8'));
		parts.push(Buffer.from([parseInt(m[0].slice(1), 16)]));
		last = m.index + 3;
	}
	parts.push(Buffer.from(value.slice(last), 'utf8'));
	return Buffer.concat(parts).toString('utf8');
}

function compare(a, b) {
	if (a.length !== b.length) return b.length - a.length;
	return a < b ? -1 : a > b ? 1 : 0;
}

function escapeRegex(value) {
	const special = '.*+?^' + String.fromCharCode(36) + '{}()|[]' + String.fromCharCode(92);
	let result = '';
	for (const ch of value) {
		if (special.includes(ch)) result += String.fromCharCode(92);
		result += ch;
	}
	return result;
}

export function redactError(message, url, headers = {}) {
	let result = String(message);
	const [redacted, secrets] = splitSecrets(url);
	if (url && url !== redacted) {
		const forms = [...new Set([url, url.trim(), JSON.stringify(url).slice(1, -1)])];
		forms.sort(compare);
		for (const form of forms) {
			if (form) result = result.split(form).join(redacted);
		}
	}
	for (const headerValue of Object.values(headers || {})) {
		if (headerValue) {
			secrets.push(headerValue);
			const sep = headerValue.indexOf(' ');
			if (sep >= 0 && headerValue.slice(sep + 1).trim()) {
				secrets.push(headerValue.slice(sep + 1).trim());
			}
		}
	}
	const variants = new Set();
	for (const secret of secrets) {
		const decoded = decode(secret);
		for (const v of [
			secret,
			decoded,
			encode(secret),
			encode(secret, true),
			encode(decoded),
			encode(decoded, true),
			JSON.stringify(secret).slice(1, -1),
		]) {
			if (v) variants.add(v);
		}
	}
	if (variants.size) {
		const ordered = [...variants].sort(compare);
		const pattern = ordered.map(escapeRegex).join('|');
		result = result.replace(new RegExp(pattern, 'g'), '***');
	}
	result = result.replace(/[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s'"<>]+/g, (m) => redactUrl(m));
	result = result.replace(/\?[^\s'"<>#]+/g, '?***');
	return result;
}
