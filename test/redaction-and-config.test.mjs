
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const bin = fileURLToPath(new URL('../bin/mcp-doctor.mjs', import.meta.url));
const secrets = ['test-user', 'test-password', 'test-query-token'];

function fixture(t) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-'));
	t.after(() => {
		const config = path.join(root, '.mcp.json');
		if (fs.existsSync(config)) fs.chmodSync(config, 0o600);
		fs.rmSync(root, { recursive: true, force: true });
	});
	return root;
}

function run(root, ...args) {
	return new Promise((resolve, reject) => {
		const child = spawn(
			process.execPath,
			[bin, '--cwd', root, '--home', root, '--timeout-ms', '1000', ...args],
			{ cwd: root }
		);
		let stdout = '';
		let stderr = '';
		child.stdout.setEncoding('utf8').on('data', (chunk) => (stdout += chunk));
		child.stderr.setEncoding('utf8').on('data', (chunk) => (stderr += chunk));
		child.on('error', reject);
		child.on('close', (code) => resolve({ code, stdout, stderr }));
	});
}

const cases = [
	['not a url?token=test-query-token', 'not a url?***'],
	['http://test-user:test-password@127.0.0.1:1/mcp', 'http://***:***@127.0.0.1:1/mcp'],
	[
		'ftp://test-user:test-password@127.0.0.1:1/mcp?token=test-query-token',
		'ftp://***:***@127.0.0.1:1/mcp?***',
	],
	[
		'//test-user:test-password@localhost/mcp?token=test-query-token',
		'//***:***@localhost/mcp?***',
	],
];

for (const [url, redacted] of cases) {
	for (const format of ['text', 'json', 'sarif']) {
		test('redacts URL credentials in ' + format + ': ' + redacted, async (t) => {
			const root = fixture(t);
			fs.writeFileSync(path.join(root, '.mcp.json'), JSON.stringify({ mcpServers: { remote: { url } } }));
			const result = await run(root, '--format', format);
			assert.equal(result.code, 0, result.stderr);
			const output = result.stdout + result.stderr;
			for (const secret of secrets) assert.ok(!output.includes(secret), output);
			if (format !== 'sarif') assert.ok(output.includes(redacted), output);
			if (format === 'json') assert.equal(JSON.parse(result.stdout).servers[0].status, 'error');
		});
	}
}

for (const format of ['text', 'json']) {
	test('redacts query from server error in ' + format, async (t) => {
		const root = fixture(t);
		const server = http.createServer((req, res) => {
			req.resume();
			res.writeHead(401);
			res.end('request failed for http://' + req.headers.host + req.url + '; token test-query-token');
		});
		await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
		try {
			const url = 'http://127.0.0.1:' + server.address().port + '/mcp?token=test-query-token';
			fs.writeFileSync(path.join(root, '.mcp.json'), JSON.stringify({ mcpServers: { remote: { url } } }));
			const result = await run(root, '--format', format);
			assert.equal(result.code, 0, result.stderr);
			const output = result.stdout + result.stderr;
			assert.ok(output.includes('HTTP 401'), output);
			assert.ok(output.includes('***'), output);
			assert.ok(!output.includes('test-query-token'), output);
		} finally {
			server.closeAllConnections?.();
			await new Promise((resolve) => server.close(resolve));
		}
	});
}

async function assertInvalid(root, message) {
	const result = await run(root, '--json');
	assert.equal(result.code, 0, result.stderr);
	const report = JSON.parse(result.stdout);
	assert.ok(
		report.warnings.some((warning) => warning.includes('.mcp.json') && warning.includes(message)),
		JSON.stringify(report.warnings)
	);
	assert.notEqual(report.summary.grade, 'A');
	assert.ok(report.gradeReasons.some((reason) => reason.includes('invalid or unreadable')));

	const text = await run(root);
	assert.ok(text.stdout.includes('warning:') || text.stdout.includes('Warnings:'));
	assert.ok(text.stdout.includes('Grade: B'));

	for (const grade of ['A', 'F']) {
		const gated = await run(root, '--json', '--min-grade', grade);
		assert.notEqual(gated.code, 0);
		assert.ok(gated.stderr.includes('invalid or unreadable configuration'));
	}
}

const invalid = [
	[Buffer.from('{broken'), ''],
	[Buffer.from([255]), ''],
	[Buffer.from('[]'), 'expected a JSON object'],
	[Buffer.from('{"mcpServers": []}'), "'mcpServers' must be an object"],
	[Buffer.from('{"mcpServers": null}'), "'mcpServers' must be an object"],
	[Buffer.from('{"mcpServers": "bad"}'), "'mcpServers' must be an object"],
	[Buffer.from('{"servers": false}'), "'servers' must be an object"],
];

for (const [index, [content, message]] of invalid.entries()) {
	test('invalid config fails minimum grade: ' + (index + 1), async (t) => {
		const root = fixture(t);
		fs.writeFileSync(path.join(root, '.mcp.json'), content);
		await assertInvalid(root, message);
	});
}

test(
	'unreadable config fails minimum grade',
	{ skip: !process.getuid || process.getuid() === 0 || process.platform === 'win32' },
	async (t) => {
		const root = fixture(t);
		const config = path.join(root, '.mcp.json');
		fs.writeFileSync(config, '{"mcpServers": {}}');
		fs.chmodSync(config, 0);
		try {
			await assertInvalid(root, '');
		} finally {
			fs.chmodSync(config, 0o600);
		}
	}
);

for (const content of [
	'{"mcpServers": {}}',
	'{"servers": {}}',
	'{"theme": "dark"}',
	'{"mcpServers": {"off": {"command": "echo", "disabled": true}}}',
]) {
	test('valid config passes minimum grade: ' + content, async (t) => {
		const root = fixture(t);
		fs.writeFileSync(path.join(root, '.mcp.json'), content);
		const result = await run(root, '--json', '--min-grade', 'A');
		assert.equal(result.code, 0, result.stderr);
		const report = JSON.parse(result.stdout);
		assert.deepEqual(report.warnings, []);
		assert.equal(report.summary.grade, 'A');
	});
}
