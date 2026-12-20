import { spawn } from 'node:child_process';
import { access, mkdir, readFile, readdir, rm, rmdir, writeFile } from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import process from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { chromium } from 'playwright';

import {
    OPERATOR_FIXTURE_CREATED_AT,
    OPERATOR_FIXTURE_TIMESTAMP,
    buildCompletedDiscoveryPhasePlan,
    buildOperatorFixtureBlueprint,
    buildOperatorFixtureSummary,
} from './browser_fixtures.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

function assert(condition, message) {
    if (!condition) {
        throw new Error(message);
    }
}

function resolvePythonCommand() {
    return process.env.VISUALIZATION_BROWSER_TEST_PYTHON
        || process.env.FRONTEND_BUILD_PYTHON
        || 'python';
}

function findFreePort() {
    return new Promise((resolve, reject) => {
        const server = net.createServer();
        server.unref();
        server.on('error', reject);
        server.listen(0, '127.0.0.1', () => {
            const address = server.address();
            if (!address || typeof address === 'string') {
                server.close(() => reject(new Error('Failed to allocate a local TCP port.')));
                return;
            }

            const { port } = address;
            server.close((closeError) => {
                if (closeError) {
                    reject(closeError);
                    return;
                }
                resolve(port);
            });
        });
    });
}

function startServer(port) {
    const logs = { stdout: [], stderr: [] };
    const child = spawn(
        resolvePythonCommand(),
        ['-m', 'uvicorn', 'web_app:app', '--app-dir', 'src', '--host', '127.0.0.1', '--port', String(port), '--log-level', 'warning'],
        {
            cwd: repoRoot,
            env: {
                ...process.env,
                PYTHONUTF8: process.env.PYTHONUTF8 || '1',
            },
            stdio: ['ignore', 'pipe', 'pipe'],
        },
    );

    const handle = { child, spawnError: null };
    child.stdout.on('data', (chunk) => logs.stdout.push(chunk.toString()));
    child.stderr.on('data', (chunk) => logs.stderr.push(chunk.toString()));
    // Without this listener a missing interpreter crashes the process before seeded output is restored.
    child.on('error', (error) => {
        handle.spawnError = error;
        logs.stderr.push(`Failed to start server process: ${error.message}\n`);
    });

    return Object.assign(handle, {
        getLogs() {
            return `${logs.stdout.join('')}${logs.stderr.join('')}`.trim();
        },
    });
}

async function stopServer(serverHandle) {
    if (!serverHandle?.child || serverHandle.spawnError || serverHandle.child.exitCode !== null) {
        return;
    }

    const child = serverHandle.child;

    await new Promise((resolve) => {
        const finish = () => resolve();
        child.once('exit', finish);

        if (process.platform === 'win32') {
            const killer = spawn('taskkill', ['/pid', String(child.pid), '/t', '/f'], {
                stdio: 'ignore',
            });
            killer.once('exit', finish);
            killer.once('error', () => {
                child.kill();
                finish();
            });
            return;
        }

        child.kill('SIGTERM');
        setTimeout(() => {
            if (child.exitCode === null) {
                child.kill('SIGKILL');
            }
        }, 2000).unref();
    });
}

async function runPhase(label, action) {
    const startedAt = Date.now();
    console.log(`[browser-regression] starting ${label}`);
    try {
        const result = await action();
        console.log(`[browser-regression] completed ${label} in ${Date.now() - startedAt}ms`);
        return result;
    } catch (error) {
        console.error(`[browser-regression] failed ${label} after ${Date.now() - startedAt}ms`);
        throw error;
    }
}

async function waitForServer(baseUrl, serverHandle = null, timeoutMs = 30000) {
    const deadline = Date.now() + timeoutMs;
    let lastError = null;

    while (Date.now() < deadline) {
        if (serverHandle?.spawnError) {
            throw new Error(`Server process failed to start: ${serverHandle.spawnError.message}. Set VISUALIZATION_BROWSER_TEST_PYTHON to the project interpreter.`);
        }
        try {
            const response = await fetch(baseUrl, { redirect: 'manual' });
            if (response.ok) {
                return;
            }
            lastError = new Error(`Unexpected HTTP ${response.status}`);
        } catch (error) {
            lastError = error;
        }

        await delay(500);
    }

    throw new Error(`Timed out waiting for ${baseUrl}: ${lastError instanceof Error ? lastError.message : String(lastError)}`);
}

async function postJson(url, payload = {}) {
    const response = await fetch(url, {
        method: 'POST',
        headers: {
            'content-type': 'application/json',
        },
        body: JSON.stringify(payload),
    });
    const responsePayload = await response.json().catch(() => ({}));
    assert(
        response.ok,
        `${url} returned HTTP ${response.status}: ${responsePayload?.detail || responsePayload?.message || 'unknown error'}`,
    );
    return responsePayload;
}

async function prepareOperatorExportCapability(baseUrl, seededRuntimeState) {
    await postJson(`${baseUrl}/api/capabilities/export_tools/install`);
    await postJson(`${baseUrl}/api/capabilities/export_tools/config`, {
        config: {
            source_dir: path.join(repoRoot, 'output'),
            export_dir: seededRuntimeState.exportDir,
        },
    });
    await postJson(`${baseUrl}/api/capabilities/export_tools/enable`);
    await postJson(`${baseUrl}/api/capabilities/export_tools/test`);
}

function findOverlappingLabels(labels) {
    const overlaps = [];

    for (let leftIndex = 0; leftIndex < labels.length; leftIndex += 1) {
        for (let rightIndex = leftIndex + 1; rightIndex < labels.length; rightIndex += 1) {
            const left = labels[leftIndex];
            const right = labels[rightIndex];
            const overlapX = Math.min(left.right, right.right) - Math.max(left.left, right.left);
            const overlapY = Math.min(left.bottom, right.bottom) - Math.max(left.top, right.top);

            if (overlapX > 8 && overlapY > 8) {
                overlaps.push({
                    first: left.text,
                    second: right.text,
                    overlapX,
                    overlapY,
                });
            }
        }
    }

    return overlaps;
}

function jsonRoutePayload(payload, status = 200) {
    return {
        status,
        contentType: 'application/json',
        body: JSON.stringify(payload),
    };
}

async function routeJson(page, url, payload, status = 200) {
    await page.route(url, async (route) => {
        await route.fulfill(jsonRoutePayload(payload, status));
    });
}

function sseRoutePayload(events, status = 200) {
    return {
        status,
        contentType: 'text/event-stream',
        headers: {
            'cache-control': 'no-cache',
        },
        body: events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join(''),
    };
}

async function routeSse(page, url, events, status = 200) {
    await page.route(url, async (route) => {
        await route.fulfill(sseRoutePayload(events, status));
    });
}

async function dismissWelcomeSplashIfPresent(page, options = {}) {
    const welcomeSplash = page.locator('[data-testid="welcome-splash-modal"]');
    const isVisible = await welcomeSplash.isVisible().catch(() => false);
    if (!isVisible) {
        return false;
    }

    await page.getByRole('heading', { name: 'Welcome to Splunk Discovery Tool' }).waitFor({ timeout: 30000 });
    if (options.dontShowAgain) {
        await welcomeSplash.locator('[data-testid="welcome-splash-dismiss-checkbox"]').check();
    }
    await welcomeSplash.getByRole('button', { name: 'Get Started' }).click();
    await welcomeSplash.waitFor({ state: 'hidden', timeout: 30000 });
    return true;
}

async function pathExists(targetPath) {
    try {
        await access(targetPath);
        return true;
    } catch {
        return false;
    }
}

async function readJsonFile(filePath) {
    return JSON.parse(await readFile(filePath, 'utf8'));
}

async function createOperatorFixtureSession() {
    const outputDir = path.join(repoRoot, 'output');
    const exportDir = path.join(outputDir, 'exports');
    const trackedFiles = new Map();
    const timestamp = OPERATOR_FIXTURE_TIMESTAMP;
    const createdAt = OPERATOR_FIXTURE_CREATED_AT;
    const exportDirExisted = await pathExists(exportDir);

    await mkdir(outputDir, { recursive: true });
    await mkdir(exportDir, { recursive: true });

    const blueprintName = `v2_intelligence_blueprint_${timestamp}.json`;
    const insightsName = `v2_insights_brief_${timestamp}.md`;
    const runbookName = `v2_operator_runbook_${timestamp}.md`;
    const handoffName = `v2_developer_handoff_${timestamp}.md`;
    const summaryName = `v2_ai_summary_${timestamp}.json`;
    const reportPaths = [blueprintName, insightsName, runbookName, handoffName, summaryName];

    const writeTrackedFile = async (filePath, content) => {
        if (!trackedFiles.has(filePath)) {
            trackedFiles.set(filePath, await pathExists(filePath) ? await readFile(filePath, 'utf8') : null);
        }
        await writeFile(filePath, content, 'utf8');
    };

    const blueprintPayload = buildOperatorFixtureBlueprint(timestamp, createdAt);
    const summaryPayload = buildOperatorFixtureSummary(timestamp);
    const insightsMarkdown = [
        '# Intelligence Brief',
        '',
        `Session: ${timestamp}`,
        '',
        '## Highest Value Gaps',
        '- Admin login failures are not tied to an explicit alert.',
        '',
        '## Risk Register',
        '- Delayed authentication anomaly detection remains the top review item.',
        '',
        '## Vulnerability Hypotheses',
        '- Authentication drift on search-head-01 should be rechecked after alert tuning.',
        '',
    ].join('\n');
    const runbookMarkdown = [
        '# Operator Runbook',
        '',
        '## Action Queue',
        '1. Validate authentication monitoring coverage (high)',
        '   - Category: security',
        '   - Why: Repeated failed logins must map cleanly to an alert path.',
        '',
        '## Recursive Analysis Loops',
        '1. Authentication Review Loop',
        '   - Objective: Re-check failed login behavior after alert tuning.',
        '   - Trigger: Any repeated failed login activity over baseline.',
        '   - Deliverable: Closure evidence plus refreshed anomaly counts.',
        '',
    ].join('\n');
    const handoffMarkdown = [
        '# Developer Handoff',
        '',
        '## What this bundle contains',
        '- `intelligence_blueprint.json`: machine-readable discovery output schema',
        '- `insights_brief.md`: human summary for stakeholders',
        '- `operator_runbook.md`: action queue from recommendations',
        '- `developer_handoff.md`: this guide',
        '',
        '## Repurpose strategy',
        '1. Use the authentication coverage gap as the primary regression anchor.',
        '2. Preserve the known-good SPL query for reuse in operator workflows.',
        '',
        '## Contract notes',
        '- This seeded fixture exists only to make browser regressions deterministic on clean runners.',
        '',
    ].join('\n');

    const manifestPath = path.join(outputDir, 'discovery_sessions.json');
    let manifestSessions = [];
    if (await pathExists(manifestPath)) {
        try {
            const existingManifest = await readJsonFile(manifestPath);
            if (Array.isArray(existingManifest)) {
                manifestSessions = existingManifest;
            }
        } catch {
            manifestSessions = [];
        }
    }

    const fixtureSession = {
        timestamp,
        created_at: createdAt,
        overview: blueprintPayload.overview,
        report_paths: reportPaths,
        mcp_capabilities: {
            tool_count: 2,
            tools: ['export_tools', 'rag_chromadb'],
        },
        personas: {
            admin: {
                title: 'Authentication monitoring validation',
                summary: 'Validate alert coverage and preserve the known-good auth-failure query.',
            },
        },
        readiness_score: blueprintPayload.readiness_score,
        stats: {
            discovery_steps: 3,
            classification_groups: 1,
            recommendation_count: 1,
            suggested_use_case_count: 1,
        },
    };
    const nextManifest = [
        fixtureSession,
        ...manifestSessions.filter((session) => session && session.timestamp !== timestamp),
    ].sort((left, right) => String(right?.timestamp || '').localeCompare(String(left?.timestamp || '')));

    await writeTrackedFile(path.join(outputDir, blueprintName), JSON.stringify(blueprintPayload, null, 2));
    await writeTrackedFile(path.join(outputDir, insightsName), insightsMarkdown);
    await writeTrackedFile(path.join(outputDir, runbookName), runbookMarkdown);
    await writeTrackedFile(path.join(outputDir, handoffName), handoffMarkdown);
    await writeTrackedFile(path.join(outputDir, summaryName), JSON.stringify(summaryPayload, null, 2));
    await writeTrackedFile(manifestPath, JSON.stringify(nextManifest, null, 2));

    return {
        timestamp,
        createdAt,
        reportPaths,
        exportDir,
        async restore() {
            for (const [filePath, originalContent] of Array.from(trackedFiles.entries()).reverse()) {
                if (originalContent === null) {
                    await rm(filePath, { force: true });
                } else {
                    await writeFile(filePath, originalContent, 'utf8');
                }
            }
            if (!exportDirExisted && (await readdir(exportDir).catch(() => ['?'])).length === 0) {
                await rmdir(exportDir).catch(() => {});
            }
        },
    };
}

async function findLatestSummarySession() {
    const outputDir = path.join(repoRoot, 'output');
    const manifestPath = path.join(outputDir, 'discovery_sessions.json');
    let sessions = [];

    if (!(await pathExists(outputDir))) {
        return null;
    }

    if (await pathExists(manifestPath)) {
        const payload = await readJsonFile(manifestPath);
        if (Array.isArray(payload)) {
            sessions = payload
                .filter((session) => session && typeof session.timestamp === 'string')
                .sort((left, right) => String(right.timestamp).localeCompare(String(left.timestamp)));
        }
    }

    for (const session of sessions) {
        const summaryPath = path.join(outputDir, `v2_ai_summary_${session.timestamp}.json`);
        if (await pathExists(summaryPath)) {
            return {
                timestamp: session.timestamp,
                createdAt: session.created_at || null,
                reportPaths: Array.isArray(session.report_paths) ? session.report_paths : [],
            };
        }
    }

    const outputEntries = await readdir(outputDir, { withFileTypes: true });
    const summaryTimestamps = outputEntries
        .filter((entry) => entry.isFile())
        .map((entry) => {
            const match = /^v2_ai_summary_(\d{8}_\d{6})\.json$/i.exec(entry.name);
            return match ? match[1] : null;
        })
        .filter(Boolean)
        .sort((left, right) => String(right).localeCompare(String(left)));

    if (summaryTimestamps.length === 0) {
        return null;
    }

    const timestamp = summaryTimestamps[0];
    const reportPaths = outputEntries
        .filter((entry) => entry.isFile() && entry.name.includes(timestamp) && entry.name.startsWith('v2_'))
        .map((entry) => entry.name)
        .sort();

    return {
        timestamp,
        createdAt: null,
        reportPaths,
    };
}

async function seedOperatorRuntimeState() {
    const runtimeStatePath = path.join(repoRoot, 'output', 'runtime_state.json');
    const exportDir = path.join(repoRoot, 'output', 'exports');
    const configPaths = [
        path.join(repoRoot, 'config.encrypted'),
        path.join(repoRoot, '.config.key'),
    ];
    const originalConfigFiles = new Map();
    for (const configPath of configPaths) {
        originalConfigFiles.set(configPath, await pathExists(configPath) ? await readFile(configPath) : null);
    }
    const originalRuntimeState = await pathExists(runtimeStatePath)
        ? await readFile(runtimeStatePath, 'utf8')
        : null;
    let fixtureSession = null;
    let latestSession = await findLatestSummarySession();
    if (!latestSession) {
        fixtureSession = await createOperatorFixtureSession();
        latestSession = {
            timestamp: fixtureSession.timestamp,
            createdAt: fixtureSession.createdAt,
            reportPaths: fixtureSession.reportPaths,
        };
    }
    const completedAt = new Date().toISOString();
    const phasePlan = buildCompletedDiscoveryPhasePlan(completedAt);
    const reportCount = latestSession.reportPaths.length;
    const runtimeStatePayload = {
        schema_version: 1,
        saved_at: completedAt,
        discovery_runtime_state: {
            status: 'completed',
            session_id: `operator-regression-${latestSession.timestamp}`,
            pipeline_version: 'v2',
            started_at: latestSession.createdAt || completedAt,
            updated_at: completedAt,
            completed_at: completedAt,
            result_timestamp: latestSession.timestamp,
            report_count: reportCount,
            error: null,
            current_phase_key: 'artifact_packaging',
            current_phase_title: 'Save reports',
            phase_plan: phasePlan,
            last_run_outcome: {
                status: 'completed',
                title: 'Discovery run completed',
                summary: `Finished at ${completedAt} and produced ${reportCount} report artifact${reportCount === 1 ? '' : 's'}.`,
                completed_at: completedAt,
                result_timestamp: latestSession.timestamp,
                report_count: reportCount,
                phase_title: 'Save reports',
                error: null,
            },
            progress: {
                percentage: 100,
                current_step: 100,
                total_steps: 100,
                description: 'Artifact packaging complete.',
                eta_seconds: 0,
                eta_method: 'stage_calibrated',
            },
        },
        summarization_progress: {
            [latestSession.timestamp]: {
                session_id: latestSession.timestamp,
                stage: 'complete',
                progress: 100,
                message: 'Summary available from cache.',
                started_at: completedAt,
                updated_at: completedAt,
                completed_at: completedAt,
            },
        },
    };

    await writeFile(runtimeStatePath, JSON.stringify(runtimeStatePayload, null, 2), 'utf8');

    return {
        exportDir: fixtureSession?.exportDir || exportDir,
        fixtureCreated: !!fixtureSession,
        latestSession,
        async restore() {
            if (originalRuntimeState === null) {
                await rm(runtimeStatePath, { force: true });
            } else {
                await writeFile(runtimeStatePath, originalRuntimeState, 'utf8');
            }
            if (fixtureSession) {
                await fixtureSession.restore();
            }
            for (const [configPath, originalContent] of originalConfigFiles) {
                if (originalContent === null) {
                    await rm(configPath, { force: true });
                } else {
                    await writeFile(configPath, originalContent);
                }
            }
        },
    };
}

async function assertChatPromptContains(page, expectedText) {
    const dialog = page.getByRole('dialog');
    await dialog.waitFor({ state: 'visible' });

    const input = page.getByLabel('Chat message input');
    await input.waitFor({ state: 'visible' });
    const value = await input.inputValue();
    assert(
        value.includes(expectedText),
        `Expected the chat input to include "${expectedText}", but received: ${value}`,
    );
}

async function closeChatModal(page) {
    const closeButton = page.getByRole('button', { name: 'Close chat' });
    if (await closeButton.count()) {
        await closeButton.first().click();
    }
}

async function expandDiscoveryReportHierarchy(page, reportLabel) {
    const toggleOrder = [
        'discovery-report-year-toggle',
        'discovery-report-month-toggle',
        'discovery-report-day-toggle',
        'discovery-report-session-toggle',
    ];

    for (const testId of toggleOrder) {
        if (await page.getByTestId('discovery-report-row').count()) {
            break;
        }

        const toggle = page.getByTestId(testId).first();
        if (await toggle.count()) {
            await toggle.click({ force: true });
        }
    }

    const reportRows = page.getByTestId('discovery-report-row');
    assert(await reportRows.count() > 0, `Report hierarchy did not expose ${reportLabel} after expansion.`);
}

async function runBrowserRegression(baseUrl) {
    const browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1200 } });
    const pageErrors = [];
    page.on('pageerror', (error) => pageErrors.push(error instanceof Error ? error.message : String(error)));

    try {
        await page.goto(`${baseUrl}/?view=visualization-regression`, { waitUntil: 'networkidle' });
        await page.locator('[data-testid="visualization-regression-root"]').waitFor({ state: 'visible' });

        const barRects = page.locator('[data-testid="visualization-regression-bar-rect"]');
        const barHeights = await barRects.evaluateAll((elements) => elements.map((element) => Number(element.getAttribute('height') || 0)));
        assert(barHeights.length === 8, `Expected 8 regression bars, received ${barHeights.length}.`);
        assert(barHeights.every((height) => Number.isFinite(height) && height > 4), `Detected collapsed or invalid bar heights: ${barHeights.join(', ')}`);

        const linePoints = await page.locator('[data-testid="visualization-regression-line-point"]').count();
        assert(linePoints === 8, `Expected 8 line points, received ${linePoints}.`);

        const barLabels = await page.locator('[data-testid="visualization-regression-bar-axis-label"]').evaluateAll((elements) => {
            return elements.map((element) => {
                const rect = element.getBoundingClientRect();
                return {
                    text: (element.textContent || '').trim(),
                    fullLabel: element.dataset.fullLabel || '',
                    truncated: element.dataset.truncated === 'true',
                    left: rect.left,
                    right: rect.right,
                    top: rect.top,
                    bottom: rect.bottom,
                };
            });
        });

        assert(barLabels.length === 8, `Expected 8 bar axis labels, received ${barLabels.length}.`);
        const truncatedLabels = barLabels.filter((label) => label.truncated && label.fullLabel.length > label.text.length);
        assert(truncatedLabels.length >= 6, `Expected dense labels to truncate aggressively, but only ${truncatedLabels.length} labels were truncated.`);

        const overlaps = findOverlappingLabels(barLabels);
        assert(overlaps.length === 0, `Detected overlapping dense bar labels: ${overlaps.map((entry) => `${entry.first} vs ${entry.second}`).join('; ')}`);

        await barRects.first().hover();
        const firstBarBoxHighlight = await page.locator('[data-testid="visualization-regression-bar-data-box"]').first().getAttribute('data-highlighted');
        assert(firstBarBoxHighlight === 'true', 'Hovering the first bar did not highlight the corresponding data box.');

        await page.locator('[data-testid="visualization-regression-bar-data-box"]').nth(1).hover();
        const secondBarHighlight = await page.locator('[data-testid="visualization-regression-bar-rect"]').nth(1).getAttribute('data-highlighted');
        assert(secondBarHighlight === 'true', 'Hovering the second bar data box did not highlight the corresponding bar.');

        const barDataBoxCount = await page.locator('[data-testid="visualization-regression-bar-data-box"]').count();
        assert(barDataBoxCount === 8, `Expected 8 bar data boxes, received ${barDataBoxCount}.`);

        await page.locator('[data-testid="visualization-regression-line-point-target"]').first().hover();
        const firstLineBoxHighlight = await page.locator('[data-testid="visualization-regression-line-data-box"]').first().getAttribute('data-highlighted');
        assert(firstLineBoxHighlight === 'true', 'Hovering the first line point did not highlight the corresponding data box.');

        await page.locator('[data-testid="visualization-regression-line-data-box"]').nth(2).hover();
        const thirdLinePointHighlight = await page.locator('[data-testid="visualization-regression-line-point"]').nth(2).getAttribute('data-highlighted');
        assert(thirdLinePointHighlight === 'true', 'Hovering the third line data box did not highlight the corresponding line point.');

        const lineDataBoxCount = await page.locator('[data-testid="visualization-regression-line-data-box"]').count();
        assert(lineDataBoxCount === 8, `Expected 8 line data boxes, received ${lineDataBoxCount}.`);

        return {
            barHeights,
            linePoints,
            truncatedLabels: truncatedLabels.length,
        };
    } finally {
        await page.close();
        await browser.close();
    }
}

async function runWelcomeSplashRegression(baseUrl) {
    const browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1200 } });
    const pageErrors = [];
    page.on('pageerror', (error) => pageErrors.push(error instanceof Error ? error.message : String(error)));

    try {
        await page.goto(baseUrl, { waitUntil: 'networkidle' });
        const welcomeSplash = page.locator('[data-testid="welcome-splash-modal"]');
        await welcomeSplash.waitFor({ state: 'visible', timeout: 30000 });
        await page.getByRole('heading', { name: 'Welcome to Splunk Discovery Tool' }).waitFor({ timeout: 30000 });
        await page.getByText('This tool surveys your Splunk environment, explains what it found, and suggests what to do next.').waitFor({ timeout: 30000 });

        const splashCheckbox = welcomeSplash.locator('[data-testid="welcome-splash-dismiss-checkbox"]');
        assert(!(await splashCheckbox.isChecked()), 'Welcome splash do-not-show checkbox should be off by default.');
        assert(await welcomeSplash.getByTestId('welcome-splash-steps').locator('li').count() === 3, 'The welcome screen should list three getting-started steps.');

        await welcomeSplash.getByRole('button', { name: 'Get Started' }).click();
        await welcomeSplash.waitFor({ state: 'hidden', timeout: 30000 });
        await page.getByRole('button', { name: 'Open settings' }).click();
        await page.getByTestId('settings-tab-appearance').click();
        await page.getByTestId('settings-appearance-panel').waitFor({ timeout: 30000 });
        assert(
            (await page.getByRole('button', { name: 'Save Settings' }).count()) === 0,
            'Settings > Appearance applies changes right away, so it should not show Save Settings.',
        );
        await page.getByTestId('settings-reset-welcome-splash').click();
        await page.getByTestId('settings-tab-connections').click();
        await page.getByRole('button', { name: 'Save Settings' }).waitFor({ timeout: 30000 });
        await page.getByRole('button', { name: 'Close settings' }).click();

        await page.reload({ waitUntil: 'networkidle' });
        await welcomeSplash.waitFor({ state: 'visible', timeout: 30000 });
        await splashCheckbox.check();
        await welcomeSplash.getByRole('button', { name: 'Get Started' }).click();
        await welcomeSplash.waitFor({ state: 'hidden', timeout: 30000 });

        await page.reload({ waitUntil: 'networkidle' });
        await page.getByRole('button', { name: 'Open settings' }).waitFor({ timeout: 30000 });
        const splashStillVisible = await welcomeSplash.isVisible().catch(() => false);
        assert(!splashStillVisible, 'Welcome splash should stay hidden after selecting do-not-show-again.');
        // A configured MCP profile needs no browser preference, even while the model is unset.
        await page.evaluate(() => localStorage.removeItem('dt4sms_welcome_splash_dismissed_v1'));
        await page.route('**/connection-info', async route => {
            const response = await route.fetch();
            const json = await response.json();
            await route.fulfill({response, json:{...json, status:'partial', mcp:{configured:true}}});
        });
        await page.reload({waitUntil:'networkidle'});
        assert(!await welcomeSplash.isVisible(), 'Configured users should go straight to their workspace.');
        await page.getByRole('button', {name:'Open settings'}).click();
        await page.getByTestId('settings-tab-appearance').click();
        await page.getByTestId('settings-reset-welcome-splash').click();
        await page.reload({waitUntil:'networkidle'});
        await welcomeSplash.getByRole('button', {name:'Get Started'}).click();
        await page.reload({waitUntil:'networkidle'});
        assert(!await welcomeSplash.isVisible(), 'Show Again Next Time should be consumed once.');
        assert(pageErrors.length === 0, `Welcome splash regression encountered page errors: ${pageErrors.join(' | ')}`);

        return { persistedDismissal: true };
    } finally {
        await page.close();
        await browser.close();
    }
}

async function runWorkspaceSmoke(baseUrl) {
    const reportFilename = 'spl_library_report_20260514_120000.md';
    const reportLabel = 'SPL library report';
    const reportQuery = 'search index=reports | stats count by source';
    const libraryQuery = 'search index=_internal | stats count by sourcetype';
    const libraryAssetId = 'spl-library-asset-1';
    const libraryAsset = {
        asset_id: libraryAssetId,
        title: 'Internal Sourcetype Rollup',
        asset_type: 'spl_query_library',
        source_label: 'Report viewer',
        description: 'Reusable SPL for sourcetype rollups.',
        summary: 'Saved SPL query for reusing the main sourcetype rollup pattern.',
        preview: 'Saved SPL query for reusing the main sourcetype rollup pattern.',
        headings: ['Query', 'Context'],
        key_points: ['Summarizes sourcetype counts for the internal index.'],
        focus_terms: ['sourcetype', 'internal', 'counts'],
        usage_guidance: ['Use when validating sourcetype distribution in Splunk Web or chat.'],
        tags: ['spl', 'spl-library', 'report'],
        attributes: {
            spl_query: libraryQuery,
            app: 'search',
            earliest: '-24h',
            latest: 'now',
            origin_kind: 'report_viewer',
            origin_label: reportFilename,
            spl_intelligence: {
                query_intent: 'distribution_analysis',
                environment_fit: {
                    status: 'strong',
                    score: 92,
                    reason: 'The _internal index is present in the discovered environment and ready for validation.',
                },
                validation: {
                    status: 'known_good',
                    execution_count: 4,
                    success_count: 3,
                    failure_count: 1,
                    last_status: 'success',
                },
                reuse: {
                    tier: 'known_good',
                    score: 94,
                    known_good: true,
                    guidance: 'Reuse this query as the baseline internal sourcetype rollup before creating a new search.',
                },
            },
        },
        library_status: 'checked_in',
        checked_out_at: null,
        last_checked_in_at: '2026-05-14T12:05:00Z',
        content_path: 'knowledge_asset_20260514T120000_internal-sourcetype-rollup.md',
        import_method: 'text',
        original_filename: null,
        created_at: '2026-05-14T12:00:00Z',
        updated_at: '2026-05-14T12:05:00Z',
        text_char_count: 188,
        word_count: 27,
    };

    const capabilitiesPayload = {
        summary: {
            total: 4,
            installed: 3,
            enabled: 2,
            ready: 2,
            restart_required: 0,
        },
        capabilities: {
            rag_chromadb: {
                name: 'rag_chromadb',
                title: 'Knowledge Base',
                description: 'Indexes your reports and imported documents so the AI assistant can find relevant context.',
                purpose: 'Surface managed context assets and saved SPL queries.',
                intent: 'Give operators a persistent retrieval and context workspace.',
                category: 'rag',
                install_method: 'internal',
                maturity: 'phase4',
                runtime_available: true,
                installed: true,
                enabled: true,
                restart_required: false,
                health_status: 'ready',
                health_message: 'RAG context workspace is ready.',
                version: '1.0.0',
                dependency_packages: ['chromadb'],
                capability_set: ['managed knowledge assets', 'indexed retrieval'],
                config: {
                    storage_dir: 'output/rag/chromadb',
                    asset_dir: 'output/rag/assets',
                },
                index_summary: {
                    document_count: 4,
                    source_file_count: 2,
                    last_indexed_at: '2026-05-14T12:00:00Z',
                    sample_sources: ['output/spl_library_report_20260514_120000.md'],
                    source_type_counts: {
                        discovery_artifact: 1,
                        knowledge_asset: 1,
                    },
                },
                knowledge_asset_summary: {
                    asset_count: 1,
                    checked_in_asset_count: 1,
                    checked_out_asset_count: 0,
                    library_status_counts: {
                        checked_in: 1,
                        checked_out: 0,
                    },
                    asset_type_counts: {
                        spl_query_library: 1,
                    },
                    asset_dir: 'output/rag/assets',
                },
            },
            splunk_deeplink_tools: {
                name: 'splunk_deeplink_tools',
                title: 'Splunk Search Links',
                description: 'Build Splunk Web deep links for saved queries.',
                purpose: 'Open saved searches directly in Splunk Web.',
                intent: 'Open a finding in Splunk with one click.',
                category: 'tool_pack',
                install_method: 'internal',
                maturity: 'foundation',
                runtime_available: true,
                installed: true,
                enabled: true,
                restart_required: false,
                health_status: 'ready',
                health_message: 'Splunk deeplinks are ready.',
                version: '1.0.0',
                dependency_packages: [],
                capability_set: ['search deeplinks'],
                resolved_web_base_url: 'https://splunk.example.com',
                default_app: 'search',
                base_url_source: 'config',
                config: {
                    default_app: 'search',
                    default_earliest: '-24h',
                    default_latest: 'now',
                },
            },
            export_tools: {
                name: 'export_tools',
                title: 'Export Tools',
                description: 'Package reports for download.',
                category: 'tool_pack',
                install_method: 'internal',
                runtime_available: true,
                installed: true,
                enabled: false,
                restart_required: false,
                health_status: 'disabled',
                health_message: '',
                version: '1.0.0',
                dependency_packages: [],
                config: {},
            },
            visualization_tools: {
                name: 'visualization_tools',
                title: 'Charts',
                description: 'Draw charts from search results.',
                category: 'tool_pack',
                install_method: 'internal',
                runtime_available: true,
                installed: false,
                enabled: false,
                restart_required: false,
                health_status: 'not_installed',
                health_message: '',
                dependency_packages: [],
                config: {},
            },
        },
    };

    const assetSummaryPayload = {
        message: 'Managed knowledge assets loaded.',
        details: {
            asset_count: 1,
            checked_in_asset_count: 1,
            checked_out_asset_count: 0,
            library_status_counts: {
                checked_in: 1,
                checked_out: 0,
            },
            asset_type_counts: {
                spl_query_library: 1,
            },
            asset_dir: 'output/rag/assets',
            assets: [libraryAsset],
        },
    };

    const assetDetailPayload = {
        message: 'Managed knowledge asset detail loaded.',
        details: {
            asset: libraryAsset,
            stored_path: libraryAsset.content_path,
            stored_sections: [
                {
                    title: 'Overview',
                    content: 'Saved SPL query for reusing the main sourcetype rollup pattern.',
                    items: [],
                    line_count: 1,
                    character_count: 58,
                },
                {
                    title: 'Context',
                    content: `Saved SPL query for reuse in Splunk Web and follow-on chat workflows.\n\n## Query\n${libraryQuery}\n\n## Context\nCaptured from the report viewer.`,
                    items: [],
                    line_count: 5,
                    character_count: 165,
                },
            ],
            context_body: `Saved SPL query for reuse in Splunk Web and follow-on chat workflows.\n\n## Query\n${libraryQuery}\n\n## Context\nCaptured from the report viewer.`,
            context_character_count: 165,
            chunk_count: 1,
            chunk_sections: [
                {
                    document_id: 'spl-library-chunk-1',
                    section: 'Overview',
                    character_count: 165,
                    content: `Saved SPL query for reuse in Splunk Web and follow-on chat workflows. ${libraryQuery}`,
                },
            ],
        },
    };

    const chatStreamEvents = [
        {
            type: 'status',
            action: 'Consulting reusable SPL query context',
        },
        {
            type: 'response',
            data: {
                response: 'Start from the **saved** internal sourcetype rollup query and adapt it only if the scope changes.',
                spl_query: libraryQuery,
                capability_usage: [
                    {
                        name: 'rag_chromadb',
                        title: 'Knowledge Base',
                        category: 'rag',
                        used_in: 'llm_prompt',
                        contribution: 'Surfaced 1 reusable SPL candidate.',
                        chunks: [
                            {
                                source: 'output/rag/assets/internal-sourcetype-rollup.md',
                                score: 97,
                                snippet: 'Reusable SPL for internal telemetry analysis.',
                                source_type: 'knowledge_asset',
                            },
                        ],
                        reusable_queries: [
                            {
                                title: 'Internal Sourcetype Rollup',
                                query: libraryQuery,
                                reuse_tier: 'known_good',
                                known_good: true,
                                why_reuse: 'Known good in this environment and already aligned to _internal sourcetype analysis.',
                                environment_fit_status: 'strong',
                                validation_status: 'known_good',
                                success_count: 3,
                                failure_count: 1,
                                app: 'search',
                                earliest: '-24h',
                                latest: 'now',
                            },
                        ],
                    },
                ],
                follow_on_actions: [],
                status_timeline: [],
                iterations: 1,
                execution_time: '0.2s',
            },
        },
    ];

    const reportListPayload = {
        reports: [
            {
                name: reportFilename,
                size: 2048,
                type: 'md',
                modified: '2026-05-14T12:10:00Z',
            },
        ],
        sessions: [],
    };

    const reportDetailPayload = {
        type: 'text',
        content: [
            '# SPL Library Report',
            '',
            'Detected query:',
            '```spl',
            reportQuery,
            '```',
        ].join('\n'),
        spl_queries: [reportQuery],
    };

    const browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1200 } });
    const pageErrors = [];
    page.on('pageerror', (error) => pageErrors.push(error instanceof Error ? error.message : String(error)));

    try {
        await routeJson(page, `${baseUrl}/api/capabilities/rag/assets/${libraryAssetId}`, assetDetailPayload);
        await routeJson(page, `${baseUrl}/api/capabilities/rag/assets`, assetSummaryPayload);
        await routeJson(page, `${baseUrl}/api/capabilities`, capabilitiesPayload);
        await routeJson(page, `${baseUrl}/reports/${reportFilename}`, reportDetailPayload);
        await routeJson(page, `${baseUrl}/reports`, reportListPayload);
        await routeJson(page, `${baseUrl}/api/v2/artifacts`, { has_data: false, artifacts: [], count: 0 });
        await routeJson(page, `${baseUrl}/api/v2/intelligence`, { has_data: false, message: 'No discovery intelligence fixture needed.' });
        await routeJson(page, `${baseUrl}/api/discovery/dashboard`, { has_data: false, message: 'No dashboard fixture needed.' });

        await page.goto(baseUrl, { waitUntil: 'networkidle' });
        await dismissWelcomeSplashIfPresent(page, { dontShowAgain: true });
        assert(pageErrors.length === 0, `Workspace smoke encountered page errors: ${pageErrors.join(' | ')}`);

        await page.getByTestId('workspace-tab-discovery').click({ force: true });
        const firstReportRow = page.getByTestId('discovery-report-row').first();
        // The newest run opens on its own, so its reports show without expanding anything.
        await firstReportRow.waitFor({ state: 'visible' });
        const reportRowLabel = ((await firstReportRow.textContent()) || '').trim();
        assert(
            reportRowLabel.includes(reportLabel) && reportRowLabel.includes(reportFilename),
            `Expected the discovery report row to show "${reportLabel}" and ${reportFilename}, but received: ${reportRowLabel}`,
        );
        await firstReportRow.click({ force: true });

        const markdownViewer = page.getByTestId('report-viewer-markdown');
        await markdownViewer.waitFor({ state: 'visible' });
        const markdownHeading = ((await markdownViewer.locator('h3').first().textContent()) || '').trim();
        assert(markdownHeading === 'SPL Library Report', `Markdown reports should render headings, but the first heading was: ${markdownHeading}`);
        const markdownText = (await markdownViewer.textContent()) || '';
        assert(!markdownText.includes('# SPL Library Report'), 'Markdown reports should not show raw heading markers.');
        assert(await markdownViewer.locator('pre').count() === 1, 'Markdown reports should render fenced code as a code block.');

        await page.getByTestId('report-viewer-spl-blocks').waitFor({ state: 'visible' });
        const reportSplCardCount = await page.getByTestId('report-viewer-spl-card').count();
        assert(reportSplCardCount === 1, `Expected 1 report SPL card, received ${reportSplCardCount}.`);
        await page.getByTestId('report-viewer-spl-card').first().getByRole('button', { name: 'Use in Chat' }).click();
        await assertChatPromptContains(page, reportQuery);
        await closeChatModal(page);

        await page.getByTestId('workspace-tab-knowledge-base').click({ force: true });
        const knowledgeBaseTabSelected = await page.getByTestId('workspace-tab-knowledge-base').getAttribute('aria-selected');
        assert(knowledgeBaseTabSelected === 'true', 'Knowledge Base workspace tab did not become active.');

        // Each capability offers only the actions that fit its state.
        const readCapabilityActions = (name) => page.getByTestId(`capability-actions-${name}`).first()
            .locator('[data-capability-action]')
            .evaluateAll((buttons) => buttons.map((button) => button.getAttribute('data-capability-action')).join(','));
        await page.getByTestId('capability-actions-rag_chromadb').first().waitFor({ state: 'visible' });
        const ragActions = await readCapabilityActions('rag_chromadb');
        assert(ragActions === 'test,disable', `A ready Knowledge Base should offer Test and Turn Off only, got: ${ragActions}`);
        await page.getByTestId('workspace-tab-capabilities').click({ force: true });
        for (const [name, expected, state] of [
            ['splunk_deeplink_tools', 'test,disable', 'on'],
            ['export_tools', 'enable,uninstall', 'installed but off'],
            ['visualization_tools', 'install', 'not installed'],
        ]) {
            await page.getByTestId(`capability-actions-${name}`).first().waitFor({ state: 'visible' });
            const actions = await readCapabilityActions(name);
            assert(actions === expected, `A capability that is ${state} (${name}) should offer ${expected}, got: ${actions}`);
        }
        await page.getByTestId('workspace-tab-knowledge-base').click({ force: true });

        await page.getByTestId('context-library-filter-spl_library').waitFor({ state: 'visible' });
        await page.getByTestId('context-library-filter-spl_library').click();
        const firstLibraryCard = page.getByTestId('context-library-spl-asset-card').first();
        await firstLibraryCard.waitFor({ state: 'visible' });
        const libraryCardCount = await page.getByTestId('context-library-spl-asset-card').count();
        assert(libraryCardCount === 1, `Expected 1 SPL library asset card, received ${libraryCardCount}.`);
        const visibleLibraryQuery = firstLibraryCard.getByTestId('context-library-spl-only-query');
        await visibleLibraryQuery.waitFor({ state: 'visible' });
        const visibleLibraryQueryText = ((await visibleLibraryQuery.textContent()) || '').trim();
        assert(visibleLibraryQueryText.includes(libraryQuery), `Expected the Context SPL-only card to include the saved query, but received: ${visibleLibraryQueryText}`);
        const fitBadgeText = ((await firstLibraryCard.getByTestId('context-library-spl-fit-status').textContent()) || '').trim();
        assert(fitBadgeText.includes('Environment Fit: Strong'), `Expected strong environment-fit badge, but received: ${fitBadgeText}`);
        const validationBadgeText = ((await firstLibraryCard.getByTestId('context-library-spl-validation-status').textContent()) || '').trim();
        assert(validationBadgeText.includes('Validation: Known Good'), `Expected known-good validation badge, but received: ${validationBadgeText}`);
        const reuseBadgeText = ((await firstLibraryCard.getByTestId('context-library-spl-reuse-tier').textContent()) || '').trim();
        assert(reuseBadgeText.includes('Reuse: Known Good'), `Expected known-good reuse badge, but received: ${reuseBadgeText}`);
        const feedbackBadgeText = ((await firstLibraryCard.getByTestId('context-library-spl-feedback-counts').textContent()) || '').trim();
        assert(feedbackBadgeText.includes('Observed Runs: 3 success / 1 failure'), `Expected observed-run counts, but received: ${feedbackBadgeText}`);

        await firstLibraryCard.getByTestId('context-library-view-spl-details').click();
        await page.getByTestId('context-library-detail-spl-query').waitFor({ state: 'visible' });
        const detailFitBadgeText = ((await page.getByTestId('context-library-detail-spl-fit-status').textContent()) || '').trim();
        assert(detailFitBadgeText.includes('Environment Fit: Strong'), `Expected detail fit badge to render, but received: ${detailFitBadgeText}`);

        await routeSse(page, `${baseUrl}/chat/stream`, chatStreamEvents);
        await firstLibraryCard.getByRole('button', { name: 'Use in Chat' }).click();
        await assertChatPromptContains(page, libraryQuery);
        await page.getByRole('button', { name: 'Send chat message' }).click();
        const replyMarkdown = page.getByTestId('chat-reply-markdown').last();
        await replyMarkdown.waitFor({ state: 'visible' });
        assert(await replyMarkdown.locator('strong').count() === 1, 'Expected the chat reply to render Markdown emphasis.');
        assert(!((await replyMarkdown.textContent()) || '').includes('**'), 'Expected the chat reply to hide raw Markdown markers.');
        // Reply extras stay folded into a row of toggles until the user opens one.
        assert(await page.getByTestId('chat-capability-evidence').count() === 0, 'Expected capability evidence to stay collapsed by default even when reusable SPL candidates are present.');
        const evidenceToggle = page.getByTestId('chat-reply-toggle-evidence').last();
        assert(await evidenceToggle.getAttribute('aria-expanded') === 'false', 'Expected the capability evidence toggle to start closed.');
        await evidenceToggle.click();
        const capabilityEvidence = page.getByTestId('chat-capability-evidence');
        await capabilityEvidence.waitFor({ state: 'visible' });
        assert(await evidenceToggle.getAttribute('aria-expanded') === 'true', 'Expected capability evidence to expand after the user opens it.');
        const reusableQueryCard = page.getByTestId('chat-capability-reusable-query-card').first();
        await reusableQueryCard.waitFor({ state: 'visible' });
        const chatReuseBadgeText = ((await reusableQueryCard.getByTestId('chat-capability-reusable-query-reuse-tier').textContent()) || '').trim();
        assert(chatReuseBadgeText.includes('Reuse: Known Good'), `Expected reusable-query reuse badge, but received: ${chatReuseBadgeText}`);
        const chatFitBadgeText = ((await reusableQueryCard.getByTestId('chat-capability-reusable-query-fit-status').textContent()) || '').trim();
        assert(chatFitBadgeText.includes('Environment Fit: Strong'), `Expected reusable-query fit badge, but received: ${chatFitBadgeText}`);
        const chatValidationBadgeText = ((await reusableQueryCard.getByTestId('chat-capability-reusable-query-validation-status').textContent()) || '').trim();
        assert(chatValidationBadgeText.includes('Validation: Known Good'), `Expected reusable-query validation badge, but received: ${chatValidationBadgeText}`);
        const chatFeedbackBadgeText = ((await reusableQueryCard.getByTestId('chat-capability-reusable-query-feedback-counts').textContent()) || '').trim();
        assert(chatFeedbackBadgeText.includes('Observed Runs: 3 success / 1 failure'), `Expected reusable-query observed-run counts, but received: ${chatFeedbackBadgeText}`);
        const chatReusableQueryText = ((await reusableQueryCard.getByTestId('chat-capability-reusable-query').textContent()) || '').trim();
        assert(chatReusableQueryText.includes(libraryQuery), `Expected reusable-query card to include the saved query, but received: ${chatReusableQueryText}`);

        // The side column lists each question with the search it ran, in place of the old suggested questions.
        const sideColumn = page.getByTestId('chat-side-column');
        await sideColumn.waitFor({ state: 'visible' });
        assert(await sideColumn.getByText('Suggested questions').count() === 0, 'Expected the old suggested questions list to be gone.');
        const chatTurns = page.getByTestId('chat-turn');
        assert(await chatTurns.count() === 1, `Expected 1 question in the side column, received ${await chatTurns.count()}.`);
        const chatTurnText = ((await chatTurns.first().textContent()) || '').trim();
        assert(chatTurnText.includes(libraryQuery), `Expected the side column to show the search that ran, but received: ${chatTurnText}`);
        const dataFocus = page.getByTestId('chat-data-focus');
        await dataFocus.getByRole('button', { name: 'index=_internal', exact: true }).click();
        const chatInput = page.getByLabel('Chat message input');
        assert((await chatInput.inputValue()).includes('index=_internal'), 'Expected a data chip to add its term to the message box.');
        await chatInput.fill('');
        await chatTurns.first().getByRole('button', { name: 'Search', exact: true }).click();
        assert(await page.getByTestId('chat-reply-toggle-search').last().getAttribute('aria-expanded') === 'true', 'Expected the Search shortcut to open the search that ran.');
        await chatTurns.first().locator('button').first().click();
        await page.locator('[data-chat-message-id] .ring-4').first().waitFor({ state: 'visible' });

        const replyCopy = page.getByTestId('chat-reply-copy').last();
        await replyCopy.click();
        await replyCopy.getByText('Copied', { exact: true }).waitFor({ state: 'visible' });

        const [chatDownload] = await Promise.all([
            page.waitForEvent('download'),
            page.getByTestId('chat-export').click(),
        ]);
        const chatExportName = chatDownload.suggestedFilename();
        assert(/^chat-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}\.md$/.test(chatExportName), `Unexpected chat download name: ${chatExportName}`);
        const chatExport = await readFile(await chatDownload.path(), 'utf8');
        for (const expected of ['# Chat export', '## You (', '## Assistant (', 'Start from the **saved** internal', `\`\`\`spl\n${libraryQuery}\n\`\`\``]) {
            assert(chatExport.includes(expected), `Expected the chat download to include ${JSON.stringify(expected)}, but received:\n${chatExport}`);
        }

        // Stop ends an answer that is still running and says so in the chat.
        await page.unroute(`${baseUrl}/chat/stream`);
        let heldChatRequest = null;
        await page.route(`${baseUrl}/chat/stream`, (route) => {
            heldChatRequest = route;
        });
        await chatInput.fill('Count events by host');
        await page.getByRole('button', { name: 'Send chat message' }).click();
        const stopButton = page.getByTestId('chat-stop');
        await stopButton.waitFor({ state: 'visible' });
        await page.getByTestId('chat-turn').last().getByText('Answering...').waitFor({ state: 'visible' });
        await stopButton.click();
        await page.getByText('You stopped this answer before it finished.').waitFor({ state: 'visible' });
        await stopButton.waitFor({ state: 'hidden' });
        assert(heldChatRequest !== null, 'Expected the stopped question to reach the chat endpoint.');

        return {
            reportSplCardCount,
            libraryCardCount,
        };
    } finally {
        await page.close();
        await browser.close();
    }
}

async function runOperatorWorkflowRegression(baseUrl, seededRuntimeState) {
    const browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1200 } });
    const pageErrors = [];
    const dialogMessages = [];
    const generatedArtifacts = [];
    page.on('pageerror', (error) => pageErrors.push(error instanceof Error ? error.message : String(error)));
    page.on('dialog', async (dialog) => {
        dialogMessages.push(`${dialog.type()}: ${dialog.message()}`);
        await dialog.accept();
    });

    try {
        await page.goto(baseUrl, { waitUntil: 'networkidle' });
        await dismissWelcomeSplashIfPresent(page, { dontShowAgain: true });

        await page.locator('#workspace-tab-overview').click({ force: true });
        await page.getByText('Discovery status', { exact: true }).first().waitFor({ state: 'visible' });
        await page.getByText('Discovery run completed').first().waitFor({ state: 'visible' });

        const overviewNextStepTitles = (await page.getByTestId('overview-next-step-title').allInnerTexts()).map((title) => title.trim());
        assert(overviewNextStepTitles.length > 0, 'Overview did not show any next steps for the seeded run.');

        // Arrow keys move between workspace tabs and open them.
        await page.locator('#workspace-tab-overview').focus();
        await page.keyboard.press('ArrowRight');
        await page.waitForFunction(() => document.activeElement?.id === 'workspace-tab-findings'
            && document.activeElement?.getAttribute('aria-selected') === 'true', null, { timeout: 10000 });
        await page.getByTestId('findings-list-admin').waitFor({ state: 'visible' });
        const firstFindingTitles = [];
        for (const key of ['admin', 'analyst', 'executive']) {
            const title = page.getByTestId(`findings-list-${key}`).getByTestId('findings-item-title').first();
            if (await title.count()) firstFindingTitles.push((await title.innerText()).trim());
        }
        for (const nextStepTitle of overviewNextStepTitles) {
            assert(
                firstFindingTitles.includes(nextStepTitle) || (await page.getByTestId('findings-item-title').filter({ hasText: nextStepTitle }).count()) > 0,
                `Overview next step "${nextStepTitle}" does not appear on Findings.`,
            );
        }
        assert(overviewNextStepTitles[0] === firstFindingTitles[0], `Overview's first next step "${overviewNextStepTitles[0]}" should be the top coverage gap on Findings ("${firstFindingTitles[0]}").`);
        await page.keyboard.press('Home');
        await page.waitForFunction(() => document.activeElement?.id === 'workspace-tab-overview'
            && document.activeElement?.getAttribute('aria-selected') === 'true', null, { timeout: 10000 });

        const buildPackageButton = page.getByRole('button', { name: 'Build Report Package' });
        await buildPackageButton.waitFor({ state: 'visible' });
        assert(!(await buildPackageButton.isDisabled()), 'Build Report Package is disabled; export tools are not ready.');

        const buildResponsePromise = page.waitForResponse((response) => {
            return response.url().endsWith('/api/capabilities/exports/build') && response.request().method() === 'POST';
        });
        await buildPackageButton.click();
        const buildResponse = await buildResponsePromise;
        assert(buildResponse.ok(), `Build Report Package returned HTTP ${buildResponse.status()}.`);
        const buildPayload = await buildResponse.json();
        const exportDetails = buildPayload?.details?.export || buildPayload?.details || {};
        const generatedFiles = Array.isArray(exportDetails.generated_files) ? exportDetails.generated_files : [];
        for (const fileName of generatedFiles) {
            generatedArtifacts.push(path.join(seededRuntimeState.exportDir, fileName));
        }

        await page.getByText('New report package', { exact: true }).waitFor({ state: 'visible' });
        await page.getByText(/^Contents: .+ reports, .+ runbook, .+ style$/).waitFor({ state: 'visible' });

        await page.getByTestId('workspace-tab-discovery').click({ force: true });
        await page.getByTestId('discovery-status-card').waitFor({ state: 'visible' });

        const summaryAction = page.getByTestId('discovery-ledger-summary-action');
        await summaryAction.waitFor({ state: 'visible' });
        const summaryActionLabel = ((await summaryAction.textContent()) || '').trim();
        assert(summaryActionLabel === 'View Summary', `The Discovery status card should offer View Summary for a run with a saved summary, but showed "${summaryActionLabel}".`);

        // A finished run keeps stages and the log folded under Run details.
        const runDetails = page.getByTestId('discovery-run-details');
        assert(!(await runDetails.evaluate((element) => element.open)), 'Run details should start folded once discovery has finished.');
        await runDetails.locator('summary').click();
        await page.getByText('Discovery stages', { exact: true }).waitFor({ state: 'visible' });
        assert(await runDetails.getByTestId('discovery-stage').count() > 0, 'Run details did not list the discovery stages.');
        await runDetails.locator('summary').click();

        await expandDiscoveryReportHierarchy(page, 'cached summary session');
        const reportRowTitles = (await page.getByTestId('discovery-report-row-title').allInnerTexts()).map((title) => title.trim());
        assert(
            reportRowTitles.length > 0 && reportRowTitles.every((title) => title && !title.includes('_')),
            `Report library rows should show plain report names, but showed: ${reportRowTitles.join(', ')}`,
        );
        const cachedSummaryButtons = page.getByTestId('discovery-report-session-toggle').locator('button').filter({ hasText: 'View Summary' });
        assert(await cachedSummaryButtons.count() > 0, `Expected at least one cached summary path in Discovery, but ledger action was "${summaryActionLabel}" and no View Summary buttons were available.`);
        const summaryResponsePromise = page.waitForResponse((response) => {
            return response.url().endsWith('/summarize-session') && response.request().method() === 'POST';
        });
        await cachedSummaryButtons.first().scrollIntoViewIfNeeded();
        await cachedSummaryButtons.first().click({ force: true });
        const summaryResponse = await summaryResponsePromise;
        assert(summaryResponse.ok(), `View Summary returned HTTP ${summaryResponse.status()}.`);

        const summaryTitle = page.locator('#summary-modal-title');
        await summaryTitle.waitFor({ state: 'visible' });
        await page.getByText('Priority Actions').first().waitFor({ state: 'visible' });
        await page.getByText('Quick Wins').first().waitFor({ state: 'visible' });
        const reviewLoopCount = await page.getByText('Next Check', { exact: true }).count();
        assert(reviewLoopCount > 0, 'Summary dialog did not render a next-review section.');
        const summarySurfaceText = (await page.locator('body').textContent()) || '';
        const [, sessionYear, sessionMonth, sessionDay] = seededRuntimeState.latestSession.timestamp.match(/^(\d{4})(\d{2})(\d{2})_/) || [];
        const sessionMonthName = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][Number(sessionMonth) - 1];
        const expectedRunLabel = `Run of ${sessionMonthName} ${Number(sessionDay)}, ${sessionYear}`;
        assert(summarySurfaceText.includes(expectedRunLabel), `Summary surface did not show "${expectedRunLabel}" for the seeded session.`);
        assert(!(await summaryTitle.locator('xpath=..').textContent() || '').includes(seededRuntimeState.latestSession.timestamp), 'Summary header showed the raw session timestamp.');

        await page.locator('#summary-tab-context').click();
        await page.locator('#summary-tabpanel-context').waitFor({ state: 'visible' });
        await page.locator('#summary-tab-queries').click();
        await page.locator('#summary-tabpanel-queries').waitFor({ state: 'visible' });
        await page.locator('#summary-tab-tasks').click();
        await page.locator('#summary-tabpanel-tasks').waitFor({ state: 'visible' });
        assert(dialogMessages.length === 0, `Expected first-party summary flow without native dialogs, but received: ${dialogMessages.join(' | ')}`);

        assert(pageErrors.length === 0, `Operator workflow regression encountered page errors: ${pageErrors.join(' | ')}`);

        return {
            bundleName: exportDetails.bundle_name || null,
            dialogCount: dialogMessages.length,
            sessionTimestamp: seededRuntimeState.latestSession.timestamp,
        };
    } finally {
        for (const artifactPath of generatedArtifacts) {
            await rm(artifactPath, { force: true });
        }
        await page.close();
        await browser.close();
    }
}

async function runActiveSummaryWorkerRegression(baseUrl, seededRuntimeState) {
    const browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1200 } });
    const pageErrors = [];
    const dialogMessages = [];
    const summaryProgressPath = `${baseUrl}/summarize-progress/${seededRuntimeState.latestSession.timestamp}`;
    const summarizeSessionPath = `${baseUrl}/summarize-session`;
    const abortSummaryPath = `${baseUrl}/abort-summary`;
    const activeWorkerProgress = {
        session_id: seededRuntimeState.latestSession.timestamp,
        stage: 'ai_analysis',
        progress: 72,
        message: 'Worker-backed summary analysis is already running.',
        worker_pid: 424242,
        execution_mode: 'worker',
    };
    const abortedWorkerProgress = {
        ...activeWorkerProgress,
        stage: 'aborted',
        message: 'Summary aborted by operator.',
        worker_pid: null,
    };
    let summarizeSessionRequestCount = 0;
    let abortSummaryRequestCount = 0;

    page.on('pageerror', (error) => pageErrors.push(error instanceof Error ? error.message : String(error)));
    page.on('dialog', async (dialog) => {
        dialogMessages.push(`${dialog.type()}: ${dialog.message()}`);
        await dialog.accept();
    });

    try {
        await page.route(summaryProgressPath, async (route) => {
            await route.fulfill(jsonRoutePayload(activeWorkerProgress));
        });

        await page.route(summarizeSessionPath, async (route) => {
            summarizeSessionRequestCount += 1;
            await delay(5000);
            await route.fulfill(jsonRoutePayload({ detail: 'Request was expected to be aborted by the operator.' }, 504));
        });

        await page.route(abortSummaryPath, async (route) => {
            abortSummaryRequestCount += 1;
            await route.fulfill(jsonRoutePayload({ status: 'aborted', progress: abortedWorkerProgress }));
        });

        await page.goto(baseUrl, { waitUntil: 'networkidle' });
        await dismissWelcomeSplashIfPresent(page, { dontShowAgain: true });
        await page.getByTestId('workspace-tab-discovery').click({ force: true });
        await page.getByTestId('discovery-status-card').waitFor({ state: 'visible' });

        await expandDiscoveryReportHierarchy(page, 'active summary worker session');
        const cachedSummaryButtons = page.getByTestId('discovery-report-session-toggle').locator('button').filter({ hasText: 'View Summary' });
        assert(await cachedSummaryButtons.count() > 0, 'Expected a cached summary entry for the active-summary worker regression.');
        await cachedSummaryButtons.first().scrollIntoViewIfNeeded();
        await cachedSummaryButtons.first().click({ force: true });

        await page.getByRole('dialog').waitFor({ state: 'visible' });
        await page.getByText('Reconnect to the summary in progress?').waitFor({ state: 'visible' });
        await page.getByText('To stop it, reconnect and select Stop Summary.').waitFor({ state: 'visible' });

        const resumeSummaryButton = page.getByRole('button', { name: 'Reconnect', exact: true });
        await resumeSummaryButton.click();

        await page.getByText('Building Your Summary').waitFor({ state: 'visible' });
        await page.getByText('This summary keeps running if you close this window (process 424242). Come back later to see it, or stop it now.').waitFor({ state: 'visible' });

        const abortSummaryButton = page.getByRole('button', { name: 'Stop Summary' });
        await abortSummaryButton.waitFor({ state: 'visible' });
        await abortSummaryButton.click();

        await page.getByTestId('discovery-status-card').waitFor({ state: 'visible' });
        await page.getByText('Reconnect to the summary in progress?').waitFor({ state: 'hidden' });
        assert(summarizeSessionRequestCount === 1, `Expected exactly one summarize-session request, received ${summarizeSessionRequestCount}.`);
        assert(abortSummaryRequestCount === 1, `Expected exactly one abort-summary request, received ${abortSummaryRequestCount}.`);
        assert(dialogMessages.length === 0, `Expected first-party summary worker flow without native dialogs, but received: ${dialogMessages.join(' | ')}`);
        assert(pageErrors.length === 0, `Active summary worker regression encountered page errors: ${pageErrors.join(' | ')}`);

        return {
            sessionTimestamp: seededRuntimeState.latestSession.timestamp,
            summarizeSessionRequestCount,
            abortSummaryRequestCount,
        };
    } finally {
        await page.unroute(summaryProgressPath);
        await page.unroute(summarizeSessionPath);
        await page.unroute(abortSummaryPath);
        await page.close();
        await browser.close();
    }
}

async function main() {
    let serverHandle = null;
    let seededRuntimeState = null;

    try {
        seededRuntimeState = await seedOperatorRuntimeState();
        console.log(
            `[browser-regression] summary session ${seededRuntimeState.latestSession.timestamp} `
            + `(${seededRuntimeState.fixtureCreated ? 'seeded fixture' : 'existing output'})`,
        );
        const port = await findFreePort();
        const baseUrl = `http://127.0.0.1:${port}`;
        serverHandle = startServer(port);
        await waitForServer(baseUrl, serverHandle);
        await prepareOperatorExportCapability(baseUrl, seededRuntimeState);

        const visualizationResult = await runPhase('visualization regression', () => runBrowserRegression(baseUrl));
        const welcomeSplashResult = await runPhase('welcome splash regression', () => runWelcomeSplashRegression(baseUrl));
        const workspaceResult = await runPhase('workspace smoke', () => runWorkspaceSmoke(baseUrl));
        const operatorResult = await runPhase('operator workflow regression', () => runOperatorWorkflowRegression(baseUrl, seededRuntimeState));
        const activeSummaryWorkerResult = await runPhase(
            'active summary worker regression',
            () => runActiveSummaryWorkerRegression(baseUrl, seededRuntimeState),
        );
        console.log(`Visualization browser regression passed: ${visualizationResult.barHeights.length} bars, ${visualizationResult.linePoints} line points, ${visualizationResult.truncatedLabels} truncated dense labels.`);
        console.log(`Welcome splash regression passed: persisted dismissal ${welcomeSplashResult.persistedDismissal ? 'verified' : 'not verified'}.`);
        console.log(`Workspace browser smoke passed: ${workspaceResult.reportSplCardCount} report SPL card and ${workspaceResult.libraryCardCount} SPL library card verified.`);
        console.log(`Operator workflow regression passed: Overview handoff, report package build, and cached summary verified for session ${operatorResult.sessionTimestamp}${operatorResult.bundleName ? ` using ${operatorResult.bundleName}` : ''}.`);
        console.log(`Active summary worker regression passed: resume and abort controls validated for session ${activeSummaryWorkerResult.sessionTimestamp}.`);
    } catch (error) {
        console.error('Visualization browser regression failed.');
        console.error(error instanceof Error ? error.stack || error.message : String(error));

        const logs = serverHandle?.getLogs?.();
        if (logs) {
            console.error('Server output:');
            console.error(logs);
        }

        process.exitCode = 1;
    } finally {
        await stopServer(serverHandle);
        if (seededRuntimeState) {
            await seededRuntimeState.restore();
        }
    }
}

await main();
