import { webcrypto } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';

/**
 * Functional gate for the claims this lab makes on screen.
 *
 * The a11y and border-contrast specs prove the page is usable; nothing proved
 * the page is CORRECT. Every headline verdict here — the envelope byte counts,
 * the "Watch the wrap" replay, the cross-tenant refusal, the hash-chain break,
 * the five security properties and their weakened counterparts — is asserted
 * against values the page itself computed, and cross-checked between panels
 * wherever two panels render the same underlying value.
 *
 * These tests drive the real WebCrypto/AES paths, so per-test timeouts are
 * generous rather than the assertions being loosened.
 */

const PLAINTEXT = 'Envelope claims spec payload';
const CONTEXT = 'tenant=zeta';

type InspectorField = { bytes: number; b64: string; decodedLength: number; hex: string };
type Inspector = {
  fields: Record<string, InspectorField>;
  kekId: string;
  kekVersion: string;
};

type AuditRow = {
  index: number;
  operation: string;
  result: string;
  prev: string;
  hash: string;
  broken: boolean;
  downstream: boolean;
};

async function load(page: Page): Promise<void> {
  await page.goto('.');
  await expect(page.locator('.key-status')).toBeVisible();
  await expect(page.locator('.cl-hero-title')).toHaveText('Envelope KMS');
}

/** Clear the bootstrap scenario's keys/log so a test starts from a known slate. */
async function resetAll(page: Page): Promise<void> {
  await page.locator('#reset-btn').click();
  await expect(page.locator('.key-status-value')).toHaveText('none');
  await expect(page.locator('.audit-panel .empty-title')).toHaveText('No entries yet');
}

async function createKek(page: Page): Promise<string> {
  await page.locator('#create-key').click();
  await expect(page.locator('.key-status-value')).not.toHaveText('none');
  return (await page.locator('.key-status-value').innerText()).trim();
}

async function seal(page: Page, plaintext: string, context: string): Promise<void> {
  await page.locator('#plaintext-input').fill(plaintext);
  await page.locator('#context-input').fill(context);
  await page.locator('#seal-btn').click();
  await expect(page.locator('.wrap-step')).toHaveCount(4);
}

/** The Envelope Inspector's on-the-wire fields, decoded from the page's own base64. */
async function inspector(page: Page): Promise<Inspector> {
  return page.evaluate(() => {
    const toHex = (raw: string): string => {
      let out = '';
      for (let i = 0; i < raw.length; i += 1)
        out += raw.charCodeAt(i).toString(16).padStart(2, '0');
      return out;
    };
    const fields: Record<
      string,
      { bytes: number; b64: string; decodedLength: number; hex: string }
    > = {};
    for (const field of document.querySelectorAll('.insp-grid .insp-field')) {
      const copy = field.querySelector('.insp-copy');
      if (!copy) continue;
      const name = field.querySelector('.insp-label')?.textContent?.trim() ?? '';
      const bytes = Number.parseInt(field.querySelector('.insp-meta')?.textContent ?? '', 10);
      const b64 = copy.getAttribute('data-copy') ?? '';
      const raw = atob(b64);
      fields[name] = { bytes, b64, decodedLength: raw.length, hex: toHex(raw) };
    }
    const row = document.querySelector('.insp-meta-row');
    const values = Array.from(row?.querySelectorAll('.insp-value') ?? []).map(
      (v) => v.textContent?.trim() ?? '',
    );
    return { fields, kekId: values[0] ?? '', kekVersion: values[1] ?? '' };
  });
}

/** The four "Watch the wrap" steps, with the trailing ellipsis stripped. */
async function wrapSteps(page: Page): Promise<{
  dek: string;
  ciphertext: string;
  wrapped: string;
  zeroized: string;
  step3note: string;
  step2note: string;
}> {
  return page.evaluate(() => {
    const hexAt = (selector: string): string =>
      (document.querySelector(selector)?.textContent ?? '').replace(/…$/, '');
    const noteAt = (step: number): string =>
      document
        .querySelector(`.wrap-step[data-step="${step}"] .wrap-note`)
        ?.textContent?.replace(/\s+/g, ' ')
        .trim() ?? '';
    return {
      dek: hexAt('.wrap-step[data-step="1"] .wrap-hex.dek'),
      ciphertext: hexAt('.wrap-step[data-step="2"] .wrap-hex.ct'),
      wrapped: hexAt('.wrap-step[data-step="3"] .wrap-hex.wrapped'),
      zeroized: hexAt('.wrap-step[data-step="4"] .wrap-hex.dek.zeroized'),
      step2note: noteAt(2),
      step3note: noteAt(3),
    };
  });
}

async function auditRows(page: Page): Promise<AuditRow[]> {
  return page.evaluate(() => {
    const fieldValue = (item: Element, label: string): string => {
      for (const group of item.querySelectorAll('.audit-fields > div')) {
        if (group.querySelector('dt')?.textContent?.trim() === label) {
          return group.querySelector('dd')?.textContent?.replace(/…$/, '').trim() ?? '';
        }
      }
      return '';
    };
    return Array.from(document.querySelectorAll('.audit-item')).map((item) => ({
      index: Number.parseInt(
        (item.querySelector('.audit-idx')?.textContent ?? '').replace('#', ''),
        10,
      ),
      operation: item.querySelector('.audit-op')?.textContent?.trim() ?? '',
      result: item.querySelector('.audit-result')?.textContent?.trim() ?? '',
      prev: fieldValue(item, 'prev'),
      hash: fieldValue(item, 'hash'),
      broken: item.classList.contains('broken'),
      downstream: item.classList.contains('downstream'),
    }));
  });
}

async function auditCount(page: Page): Promise<number> {
  const text = (await page.locator('.audit-count').innerText()).trim();
  return Number.parseInt(text, 10);
}

async function timeline(page: Page): Promise<string[]> {
  return page.locator('.timeline li').allInnerTexts();
}

/** Idempotently reveal the "Ready to go deeper?" disclosure. */
async function openDeeper(page: Page): Promise<void> {
  const details = page.locator('.deeper-details');
  if (!(await details.evaluate((el) => (el as HTMLDetailsElement).open))) {
    await page.locator('#deeper-summary').click();
  }
  await expect(page.locator('#run-all-props')).toBeVisible();
}

type PropCard = {
  id: string;
  title: string;
  badge: string;
  held: boolean | null;
  mode: string;
  observed: string;
  lesson: string;
};

async function propCards(page: Page): Promise<PropCard[]> {
  return page.evaluate(() =>
    Array.from(document.querySelectorAll('.prop-card')).map((card) => {
      const result = card.querySelector('.prop-result');
      return {
        id: card.querySelector('.prop-run-btn')?.getAttribute('data-prop') ?? '',
        title: card.querySelector('.prop-title')?.textContent?.trim() ?? '',
        badge: card.querySelector('.prop-badge')?.textContent?.trim() ?? '',
        held: result ? result.classList.contains('held') : null,
        mode: card.querySelector('.prop-mode-tag')?.textContent?.trim() ?? '',
        observed: card.querySelector('.prop-observed')?.textContent?.trim() ?? '',
        lesson: card.querySelector('.prop-lesson')?.textContent?.trim() ?? '',
      };
    }),
  );
}

/** The "N/5 run" counter the security lab prints in its lede. */
async function ranCounter(page: Page): Promise<{ ran: number; total: number }> {
  const lede = await page.locator('.security-lab .panel-lede').innerText();
  const match = /(\d+)\/(\d+) run\./.exec(lede);
  if (!match) return { ran: 0, total: 0 };
  return { ran: Number.parseInt(match[1], 10), total: Number.parseInt(match[2], 10) };
}

function utf8Length(value: string): number {
  return new TextEncoder().encode(value).length;
}

function toHex(value: string): string {
  return Array.from(new TextEncoder().encode(value), (b) => b.toString(16).padStart(2, '0')).join(
    '',
  );
}

test.describe('Envelope KMS — page claims', () => {
  test('bootstrap runs the RFC vectors and renders a valid hash chain', async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (error) => pageErrors.push(error.message));
    await load(page);

    // runRfcVectors() throws before render() if any RFC 3394 / RFC 5649 vector
    // mismatches, so a rendered hero + populated panels IS the vector verdict.
    expect(pageErrors).toEqual([]);
    await expect(page.locator('.primer')).toBeVisible();
    await expect(page.locator('.audit-status')).toHaveText(/Chain valid/);

    const rows = await auditRows(page);
    expect(rows.length).toBeGreaterThan(1);
    expect(await auditCount(page)).toBe(rows.length);

    // Newest-first rendering, contiguous indices, no gaps.
    const indices = rows.map((r) => r.index);
    expect(indices).toEqual([...indices].sort((a, b) => b - a));
    expect(indices).toEqual(Array.from({ length: rows.length }, (_, i) => rows.length - 1 - i));
    expect(rows.every((r) => r.result === 'ok')).toBe(true);

    // The chain itself: entry #0 is GENESIS-rooted and every later entry's
    // prev_hash is the previous entry's hash.
    const oldestFirst = [...rows].reverse();
    expect(oldestFirst[0].prev).toBe('GENESIS');
    for (let i = 1; i < oldestFirst.length; i += 1) {
      expect(oldestFirst[i].prev).toBe(
        oldestFirst[i - 1].hash.slice(0, oldestFirst[i].prev.length),
      );
    }
    expect(rows.every((r) => !r.broken && !r.downstream)).toBe(true);
  });

  test('the hierarchy view shows exactly one active version per KEK', async ({ page }) => {
    await load(page);
    // SVG <text> has no innerText; read textContent.
    const versions = await page.locator('.hierarchy-svg .node-subtext').allTextContents();
    expect(versions.length).toBeGreaterThan(0);
    for (const line of versions) {
      expect(line.match(/·active/g) ?? []).toHaveLength(1);
    }
  });

  test('a seal produces an envelope whose declared byte counts match its own payloads', async ({
    page,
  }) => {
    await load(page);
    await resetAll(page);
    const keyId = await createKek(page);
    await seal(page, PLAINTEXT, CONTEXT);

    const insp = await inspector(page);
    const names = Object.keys(insp.fields);
    expect(names.sort()).toEqual(['aad', 'ciphertext', 'iv', 'tag', 'wrappedDEK']);

    // Every field's base64 decodes to exactly the number of bytes it claims.
    for (const [name, field] of Object.entries(insp.fields)) {
      expect(field.bytes, `${name} declared bytes`).toBe(field.decodedLength);
    }

    // AES-GCM shape.
    expect(insp.fields.iv.bytes).toBe(12);
    expect(insp.fields.tag.bytes).toBe(16);
    // AES-GCM is length-preserving: ciphertext == plaintext byte length.
    expect(insp.fields.ciphertext.bytes).toBe(utf8Length(PLAINTEXT));
    // RFC 3394 adds the 8-byte integrity block to the 32-byte DEK.
    expect(insp.fields.wrappedDEK.bytes).toBe(40);
    // The AAD is the context, verbatim and unencrypted.
    expect(insp.fields.aad.bytes).toBe(utf8Length(CONTEXT));
    expect(atob(insp.fields.aad.b64)).toBe(CONTEXT);
    // The data really was encrypted, not merely copied.
    expect(insp.fields.ciphertext.hex).not.toBe(toHex(PLAINTEXT));

    expect(insp.kekId).toBe(keyId);
    expect(insp.kekVersion).toBe('v1');

    // Counters agree with each other.
    await expect(page.locator('.key-status-meta')).toHaveText('1 envelope');
    await expect(page.locator('.hierarchy-svg .node-dek')).toHaveCount(1);

    await page.locator('#seal-btn').click();
    await expect(page.locator('.key-status-meta')).toHaveText('2 envelopes');
    await expect(page.locator('.hierarchy-svg .node-dek')).toHaveCount(2);
  });

  test('"Watch the wrap" replays the same bytes the inspector stored', async ({ page }) => {
    await load(page);
    await resetAll(page);
    await createKek(page);
    await seal(page, PLAINTEXT, CONTEXT);

    const insp = await inspector(page);
    const steps = await wrapSteps(page);

    // Step 1 shows the first 16 bytes of the plaintext DEK.
    expect(steps.dek).toMatch(/^[0-9a-f]{32}$/);
    // Step 4 shows the SAME pre-wipe hex snapshot struck through. The live
    // Uint8Array was zeroized; the lesson explicitly discloses that this
    // immutable teaching string remains.
    expect(steps.zeroized).toBe(steps.dek);
    await expect(page.locator('.wrap-hex.zeroized')).toHaveCount(1);
    await expect(page.locator('.wrap-step[data-step="4"] .wrap-note')).toContainText(
      'retained display snapshot',
    );

    // Steps 2 and 3 are the real ciphertext and wrappedDEK — byte-for-byte the
    // values the Envelope Inspector renders as base64.
    expect(insp.fields.ciphertext.hex.startsWith(steps.ciphertext)).toBe(true);
    expect(insp.fields.wrappedDEK.hex.startsWith(steps.wrapped)).toBe(true);
    expect(steps.wrapped).toMatch(/^[0-9a-f]{32}$/);

    // The DEK is never stored: the wrapped copy does not begin with it.
    expect(steps.wrapped).not.toBe(steps.dek);
    expect(insp.fields.wrappedDEK.hex).not.toContain(steps.dek);

    // The captions name the learner's own inputs and the wrapping KEK version.
    expect(steps.step2note).toContain(`plaintext "${PLAINTEXT}"`);
    expect(steps.step2note).toContain(`"${CONTEXT}"`);
    expect(steps.step3note).toContain(`${insp.kekId}@${insp.kekVersion}`);
    expect(steps.step3note).toContain('40B');
  });

  test('deterministic wrapping and envelope-property boundaries are visible and measured', async ({
    page,
  }) => {
    await load(page);
    const panel = page.locator('#envelope-property-boundaries');
    await expect(panel).toContainText('joint-binding');
    await expect(panel).toContainText('soundness');
    await expect(panel).toContainText('unlinkability');
    await expect(panel).toContainText('robustness');
    await expect(panel).toContainText('monitor or rate-limit');
    await expect(panel).toContainText('per key');
    await expect(panel).toContainText('Portable wrapped keys need authenticated attributes');
    await expect(panel).toContainText('API resemblance is not proof inheritance');
    await expect(panel).toContainText('domain-management protocol');
    await expect(panel.locator('tbody tr')).toHaveCount(3);

    await page.locator('#wrap-equality-run').click();
    const result = page.locator('#wrap-equality-result');
    await expect(result).toContainText('identical 40-byte wraps');
    await expect(result).toContainText('Fresh DEK: different wrap');
    await expect(result).toContainText('fresh KEK: different wrap');
    const displayed = await result.locator('code').allInnerTexts();
    expect(displayed).toHaveLength(2);
    expect(displayed[0]).toBe(displayed[1]);

    await expect(panel.locator('a[href="https://eprint.iacr.org/2023/1727"]')).toHaveCount(1);
    await expect(panel.locator('a[href="https://doi.org/10.6028/NIST.SP.800-38F"]')).toHaveCount(1);
    await expect(panel.locator('a[href="https://doi.org/10.1109/CSF.2019.00012"]')).toHaveCount(1);
    await expect(panel.locator('a[href="https://doi.org/10.1145/3319535.3354228"]')).toHaveCount(1);
  });

  test('the provider table distinguishes Azure symmetric and asymmetric wrapping', async ({
    page,
  }) => {
    await load(page);
    const row = page.locator('.comparison-table tbody tr').filter({
      has: page.getByRole('rowheader', { name: 'Key-protection algorithm' }),
    });
    await expect(row).toContainText('AES-KW for symmetric oct-HSM keys');
    await expect(row).toContainText('RSA-OAEP for RSA keys');
    await expect(
      page.locator(
        'a[href="https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/about-keys-details"]',
      ),
    ).toHaveCount(1);
  });

  test('the storage summary lists everything an open needs, and says context must match', async ({
    page,
  }) => {
    await load(page);
    await resetAll(page);
    await createKek(page);
    await seal(page, PLAINTEXT, CONTEXT);

    // SP 800-38D §7.2: authenticated decryption takes the key, IV, ciphertext,
    // AAD and tag. The DEK is recovered from the wrapped DEK via the named KEK,
    // so the summary must keep every one of those except the plaintext DEK.
    const foot = (await page.locator('.wrap-foot').innerText()).replace(/\s+/g, ' ');
    for (const item of [
      'ciphertext',
      'tag',
      'wrappedDEK',
      'original IV',
      'reference to the wrapping key',
    ]) {
      expect(foot).toContain(item);
    }
    expect(foot).toContain('supply the same context bytes');
    expect(foot).toContain("Don't store the plaintext DEK");
    expect(foot).not.toContain('Stored to disk');
    // The inspector fields it refers to are really there.
    const insp = await inspector(page);
    expect(Object.keys(insp.fields).sort()).toEqual([
      'aad',
      'ciphertext',
      'iv',
      'tag',
      'wrappedDEK',
    ]);

    // The prediction answer puts personal data in the encrypted payload, not the context.
    const predict = page.locator('details.seal-predict');
    await expect(predict.locator('summary')).toContainText("borrower's name");
    await predict.locator('summary').click();
    await expect(predict).toContainText('belongs in the encrypted payload');
    // And the inspector does not present base64 as protection.
    await expect(page.getByText('an encoding for display, not encryption')).toHaveCount(1);
  });

  test('empty and BOM-leading messages retain their UTF-8 bytes', async ({ page }) => {
    await load(page);
    await resetAll(page);
    await createKek(page);
    for (const plaintext of ['', '\uFEFF  Café 🔐  ']) {
      await seal(page, plaintext, CONTEXT);
      const { fields } = await inspector(page);
      expect(fields.ciphertext.decodedLength).toBe(Buffer.byteLength(plaintext, 'utf8'));
      expect(fields.tag.decodedLength).toBe(16);
      await page.locator('#open-btn').click();
      const expected = plaintext.length ? plaintext : '(empty message, 0 bytes)';
      await expect
        .poll(() => page.locator('.timeline li').last().textContent())
        .toBe(`Open -> ${expected}`);
    }
  });

  test('Open Latest round-trips to the exact plaintext that was typed', async ({ page }) => {
    await load(page);
    await resetAll(page);
    await createKek(page);
    await seal(page, PLAINTEXT, CONTEXT);

    const before = await auditCount(page);
    await page.locator('#open-btn').click();
    await expect(page.locator('.timeline li').last()).toHaveText(`Open -> ${PLAINTEXT}`);

    // Opening is a KMS Decrypt plus an envelope Open — two more audit entries.
    expect(await auditCount(page)).toBe(before + 2);
    const ops = (await auditRows(page)).map((r) => r.operation);
    expect(ops).toContain('Decrypt');
    expect(ops).toContain('Open');
    await expect(page.locator('.audit-status')).toHaveText(/Chain valid/);
  });

  test('the timeline renders typed text as text, not markup', async ({ page }) => {
    // Regression: timeline lines interpolated the learner's plaintext and context
    // straight into innerHTML, so `<b>x</b>` rendered as real markup.
    await load(page);
    await resetAll(page);
    await createKek(page);
    await seal(page, '<b>bold</b> payload', 'tenant=<i>evil</i>');
    await page.locator('#open-btn').click();
    await expect(page.locator('.timeline li').last()).toHaveText('Open -> <b>bold</b> payload');
    await expect(page.locator('.timeline b, .timeline i')).toHaveCount(0);
    const lines = await timeline(page);
    expect(lines.some((l) => l.includes('tenant=<i>evil</i>'))).toBe(true);
  });

  test('"Open as different tenant" is refused and names both contexts', async ({ page }) => {
    await load(page);
    await resetAll(page);
    await createKek(page);
    await seal(page, PLAINTEXT, CONTEXT);

    await page.locator('#open-evil-btn').click();
    const result = page.locator('.cross-tenant-result');
    await expect(result).toHaveClass(/held/);
    await expect(result.locator('.prop-badge')).toHaveText(/Refused/);
    const observed = await result.locator('.cross-tenant-observed').innerText();
    expect(observed).toContain('tenant=evil'); // the context that was claimed
    expect(observed).toContain(CONTEXT); // the context it was sealed for
    // The verdict states a reason, not a dangling colon.
    expect(observed).toMatch(/AES-GCM tag check rejected it: \S/);
    await expect(page.locator('.timeline li').last()).toHaveText(
      `Open-as-different-tenant -> refused (AAD "tenant=evil" ≠ "${CONTEXT}")`,
    );

    // The refusal is a real crypto failure, so the untouched envelope still opens.
    await page.locator('#open-btn').click();
    await expect(page.locator('.timeline li').last()).toHaveText(`Open -> ${PLAINTEXT}`);
  });

  test('the claimed context is chosen relative to the sealed one', async ({ page }) => {
    await load(page);
    await resetAll(page);
    await createKek(page);
    await seal(page, PLAINTEXT, 'tenant=evil');

    await page.locator('#open-evil-btn').click();
    const observed = await page.locator('.cross-tenant-observed').innerText();
    // Sealed as tenant=evil, so the mismatched claim flips to tenant=acme.
    expect(observed).toContain('Claimed context "tenant=acme"');
    expect(observed).toContain('sealed for "tenant=evil"');
    await expect(page.locator('.cross-tenant-result')).toHaveClass(/held/);
  });

  test('caller labels only log in the base API, while an explicit grant denies before unwrap', async ({
    page,
  }) => {
    await load(page);
    await resetAll(page);
    await page.locator('#access-policy-run').click();
    const result = page.locator('.access-policy-outcome');
    await expect(result.locator('[data-access-step="permissive"]')).toContainText(
      'Mallory receives the DEK',
    );
    await expect(result.locator('[data-access-step="denied"]')).toContainText(
      'denied before unwrap; no DEK is returned',
    );
    await expect(result.locator('[data-access-step="allowed"]')).toContainText(
      'Alice can unwrap the same DEK',
    );
    await expect(result).not.toContainText(/plaintextDEK|[0-9a-f]{64}/i);
    const entries = await auditRows(page);
    expect(
      entries.filter((entry) => entry.operation === 'Decrypt' && entry.result === 'fail'),
    ).toHaveLength(1);
    await expect(page.locator('.audit-status')).toHaveText(/Chain valid/);
    await expect(page.locator('.access-policy-note a')).toHaveCount(2);
  });

  test('rotation keeps old envelopes readable and re-wrap migrates them', async ({ page }) => {
    test.setTimeout(60_000);
    await load(page);
    await resetAll(page);
    await createKek(page);
    await seal(page, PLAINTEXT, CONTEXT);
    expect((await inspector(page)).kekVersion).toBe('v1');

    await page.locator('#rotate-btn').click();
    await expect(page.locator('.timeline li').last()).toHaveText(/RotateKey -> .+@v2$/);

    // v1 goes decrypt-only, v2 becomes the single active version.
    // SVG <text> has no innerText; read textContent.
    const versions = await page.locator('.hierarchy-svg .node-subtext').allTextContents();
    expect(versions).toHaveLength(1);
    expect(versions[0]).toContain('v1·decrypt-only');
    expect(versions[0]).toContain('v2·active');
    expect(versions[0].match(/·active/g) ?? []).toHaveLength(1);

    // The envelope is still stamped v1 and still opens — no bulk re-encryption.
    expect((await inspector(page)).kekVersion).toBe('v1');
    await page.locator('#open-btn').click();
    await expect(page.locator('.timeline li').last()).toHaveText(`Open -> ${PLAINTEXT}`);

    const beforeWrapped = (await inspector(page)).fields.wrappedDEK.b64;
    await page.locator('#rewrap-btn').click();
    await expect(page.locator('.timeline li').last()).toHaveText(/Rewrap -> .+@v2$/);

    const after = await inspector(page);
    expect(after.kekVersion).toBe('v2');
    // Only the wrapped DEK changed; the bulk ciphertext was never touched.
    expect(after.fields.wrappedDEK.b64).not.toBe(beforeWrapped);
    expect(after.fields.wrappedDEK.bytes).toBe(40);
    expect(after.fields.ciphertext.bytes).toBe(utf8Length(PLAINTEXT));

    await page.locator('#open-btn').click();
    await expect(page.locator('.timeline li').last()).toHaveText(`Open -> ${PLAINTEXT}`);
    const ops = (await auditRows(page)).map((r) => r.operation);
    expect(ops).toContain('ReEncrypt');
    expect(ops).toContain('RewrapEnvelope');
    await expect(page.locator('.audit-status')).toHaveText(/Chain valid/);
  });

  test('the controls operate on the KEK the header advertises', async ({ page }) => {
    // Regression: the header read the KEK store while the handlers read
    // state.keyId, so on first load "Rotate KEK" announced success without
    // rotating and "Generate + Seal" failed with "Create a key first".
    await load(page);
    const advertised = (await page.locator('.key-status-value').innerText()).trim();
    expect(advertised).not.toBe('none');
    await expect(page.locator('#rotate-btn')).toBeEnabled();
    await expect(page.locator('#seal-btn')).toBeEnabled();

    const before = await auditCount(page);
    await page.locator('#rotate-btn').click();
    await expect(page.locator('.timeline li').last()).toHaveText(`RotateKey -> ${advertised}@v2`);
    expect(await auditCount(page)).toBe(before + 1);

    await page.locator('#seal-btn').click();
    await expect(page.locator('.key-status-meta')).toHaveText('1 envelope');
    await expect(page.locator('.toast.error')).toHaveCount(0);
    const insp = await inspector(page);
    expect(insp.kekId).toBe(advertised);
    expect(insp.kekVersion).toBe('v2');
  });

  test('tampering breaks the chain and points at the byte that changed', async ({ page }) => {
    await load(page);
    await expect(page.locator('.audit-status')).toHaveText(/Chain valid/);
    const before = await auditCount(page);

    await page.locator('#tamper-btn').click();
    await expect(page.locator('.audit-status')).toHaveText('Broken at #1');
    // Tampering rewrites an entry; it never adds one.
    expect(await auditCount(page)).toBe(before);
    expect((await auditRows(page)).length).toBe(before);

    const explainer = page.locator('.chain-break');
    await expect(explainer.locator('.chain-break-head')).toHaveText(/Broken link at entry #1/);
    await expect(explainer.locator('.chain-break-body')).toHaveText(/prev_hash committed to the/);

    const rows = await auditRows(page);
    expect(rows.filter((r) => r.broken).map((r) => r.index)).toEqual([1]);
    expect(rows.filter((r) => r.downstream).map((r) => r.index)).toEqual([2]);

    // The stored and recomputed digests diverge exactly where the page marks them.
    const digests = await page.evaluate(() => {
      const stored = document.querySelector('.chain-break .audit-hash:not(.recomputed)');
      const recomputed = document.querySelector('.chain-break .audit-hash.recomputed');
      const mark = recomputed?.querySelector('mark.hash-diff') ?? null;
      let offset = 0;
      for (const node of Array.from(recomputed?.childNodes ?? [])) {
        if (node === mark) break;
        offset += node.textContent?.length ?? 0;
      }
      return {
        stored: (stored?.textContent ?? '').replace(/…$/, ''),
        recomputed: (recomputed?.textContent ?? '').replace(/…$/, ''),
        mark: mark?.textContent ?? '',
        offset,
      };
    });
    expect(digests.stored).toHaveLength(24);
    expect(digests.recomputed).toHaveLength(24);
    expect(digests.stored).not.toBe(digests.recomputed);
    expect(digests.recomputed.slice(0, digests.offset)).toBe(
      digests.stored.slice(0, digests.offset),
    );
    expect(digests.recomputed[digests.offset]).not.toBe(digests.stored[digests.offset]);
    expect(digests.mark).toBe(digests.recomputed.slice(digests.offset, digests.offset + 2));

    // The stored digest is the one entry #1 still displays — the log was not rewritten.
    const tamperedRow = rows.find((r) => r.index === 1);
    expect(tamperedRow?.hash).toBe(digests.stored);
    // Entry #2 still commits to that stale hash, which is what exposes the edit.
    expect(rows.find((r) => r.index === 2)?.prev).toBe(
      digests.stored.slice(0, (rows.find((r) => r.index === 2)?.prev ?? '').length),
    );
  });

  test('tampering needs two entries to have a link to break', async ({ page }) => {
    await load(page);
    await resetAll(page);
    await createKek(page);
    expect(await auditCount(page)).toBe(1);

    await page.locator('#tamper-btn').click();
    await expect(page.locator('#status-region')).toHaveText('Need at least two entries to tamper');
    await expect(page.locator('.audit-status')).toHaveText(/Chain valid/);
    await expect(page.locator('.chain-break')).toHaveCount(0);
    expect(await auditCount(page)).toBe(1);
  });

  test('every security property holds against the real build', async ({ page }) => {
    test.setTimeout(60_000);
    await load(page);
    await openDeeper(page);
    const total = await page.locator('.prop-card').count();
    expect(total).toBe(5);

    await page.locator('#run-all-props').click();
    await expect(page.locator('#status-region')).toHaveText(`All ${total} properties held`);
    await expect(page.locator('.prop-result')).toHaveCount(total);

    const cards = await propCards(page);
    expect(cards.map((c) => c.id)).toEqual([
      'aad-binding',
      'ciphertext-tamper',
      'tenant-isolation',
      'wrap-integrity',
      'rotation-access',
    ]);
    // Held + broken sums to the whole grid.
    expect(cards.filter((c) => c.held === true)).toHaveLength(total);
    expect(cards.filter((c) => c.held === false)).toHaveLength(0);
    for (const card of cards) {
      expect(card.badge, card.id).toContain('Property held');
      expect(card.mode, card.id).toBe('real build');
      expect(card.lesson, card.id).toContain('Why it matters:');
      // A verdict must say WHY it held — never a dangling "Rejected:".
      expect(card.observed.trim(), card.id).not.toMatch(/Rejected:\s*$/);
      expect(card.observed.trim().length, card.id).toBeGreaterThan(20);
    }
    // Each refusal names the primitive that did the refusing.
    expect(cards[0].observed).toMatch(/^Rejected: .*authentication failed/);
    expect(cards[1].observed).toMatch(/^Rejected: .*authentication failed/);
    expect(cards[2].observed).toContain('RFC 3394 integrity check failed');
    expect(cards[3].observed).toContain('RFC 3394 integrity check failed');
    expect(cards[4].observed).toMatch(/v1 envelope still opens; new writes now use v2/);

    expect(await ranCounter(page)).toEqual({ ran: total, total });
  });

  test('every security property breaks — and explains why — in the weakened build', async ({
    page,
  }) => {
    test.setTimeout(60_000);
    await load(page);
    await openDeeper(page);
    const total = await page.locator('.prop-card').count();

    await page.locator('#run-all-props-weakened').click();
    await expect(page.locator('#status-region')).toHaveText(
      `${total} of ${total} properties BROKEN (weakened build)`,
    );
    await expect(page.locator('.prop-result')).toHaveCount(total);

    const cards = await propCards(page);
    expect(cards.filter((c) => c.held === false)).toHaveLength(total);
    expect(cards.filter((c) => c.held === true)).toHaveLength(0);
    for (const card of cards) {
      expect(card.badge, card.id).toContain('Property broken');
      expect(card.mode, card.id).toBe('weakened build');
      expect(card.lesson, card.id).toContain('Why it matters:');
    }
    // Each weakening states the specific defense that was removed.
    expect(cards[0].observed).toContain('the seal never covered the context');
    expect(cards[1].observed).toContain('there is no tag to notice');
    expect(cards[2].observed).toContain('One shared KEK');
    expect(cards[3].observed).toContain('instead of a6a6a6a6a6a6a6a6');
    expect(cards[4].observed).toContain('permanently unreadable');

    // The AES-CTR weakening is a real bit-flip: one ciphertext byte flipped, so
    // exactly one plaintext character comes back changed.
    const flipped = /came back as "([^"]+)"/.exec(cards[1].observed)?.[1] ?? '';
    const original = /complaint: "([^"]+)"/.exec(cards[1].observed)?.[1] ?? '';
    expect(original).toBe('balance: 42');
    expect(flipped).toHaveLength(original.length);
    expect(Array.from(flipped).filter((ch, i) => ch !== original[i])).toHaveLength(1);

    // The skipped RFC 3394 check hands back a key that is NOT the DEK.
    const [recovered, realDek] = Array.from(cards[3].observed.matchAll(/([0-9a-f]{32})…/g)).map(
      (m) => m[1],
    );
    expect(recovered).toMatch(/^[0-9a-f]{32}$/);
    expect(realDek).toMatch(/^[0-9a-f]{32}$/);
    expect(recovered).not.toBe(realDek);

    expect(await ranCounter(page)).toEqual({ ran: total, total });
  });

  test('the security lab counter counts the experiments actually run', async ({ page }) => {
    test.setTimeout(60_000);
    await load(page);
    await openDeeper(page);
    const total = await page.locator('.prop-card').count();
    expect(await ranCounter(page)).toEqual({ ran: 0, total: 0 }); // counter hidden until a run

    await page.locator('.prop-run-btn[data-prop="aad-binding"][data-mode="defended"]').click();
    await expect(page.locator('.prop-result')).toHaveCount(1);
    expect(await ranCounter(page)).toEqual({ ran: 1, total });

    // Re-running the same experiment does not inflate the counter.
    await openDeeper(page);
    await page.locator('.prop-run-btn[data-prop="aad-binding"][data-mode="weakened"]').click();
    await expect(page.locator('.prop-card').first().locator('.prop-mode-tag')).toHaveText(
      'weakened build',
    );
    expect(await ranCounter(page)).toEqual({ ran: 1, total });

    await openDeeper(page);
    await page.locator('.prop-run-btn[data-prop="wrap-integrity"][data-mode="defended"]').click();
    await expect(page.locator('.prop-result')).toHaveCount(2);
    expect(await ranCounter(page)).toEqual({ ran: 2, total });

    // The counter always equals the number of rendered result blocks.
    const { ran } = await ranCounter(page);
    expect(await page.locator('.prop-result').count()).toBe(ran);
    await expect(page.locator('.prop-run-btn[data-prop="aad-binding"]').first()).toHaveText(
      'Run again',
    );
  });

  test('each scenario preset runs its workflow end to end', async ({ page }) => {
    test.setTimeout(60_000);
    await load(page);
    await resetAll(page);

    await page.locator('.preset-btn[data-preset="hello"]').click();
    await expect(page.locator('.timeline li').last()).toHaveText(/^Preset Hello World -> kek-/);
    await expect(page.locator('.key-status-meta')).toHaveText('1 envelope');

    await page.locator('.preset-btn[data-preset="rotation"]').click();
    const rotationLine = await page.locator('.timeline li').last().innerText();
    const versions = /v(\d+) to v(\d+)/.exec(rotationLine);
    expect(rotationLine).toMatch(/^Preset Rotation -> kek-/);
    expect(versions).not.toBeNull();
    expect(Number(versions?.[2])).toBe(Number(versions?.[1]) + 1);

    await page.locator('.preset-btn[data-preset="tenant"]').click();
    await expect(page.locator('.timeline li').last()).toHaveText(
      /^Preset Multi-tenant -> cross-tenant unwrap rejected: Rejected: RFC 3394 integrity check failed/,
    );
    // The preset records a real property result, which the lab renders.
    await openDeeper(page);
    const isolation = (await propCards(page)).find((c) => c.id === 'tenant-isolation');
    expect(isolation?.held).toBe(true);
    expect(isolation?.mode).toBe('real build');

    await page.locator('.preset-btn[data-preset="breach"]').click();
    await expect(page.locator('.timeline li').last()).toHaveText(
      /^Preset Breach Response -> moved \d+ envelope\(s\) to the replacement KEK; all versions of the old key are pending deletion \(7 days\)$/,
    );
    const ops = (await auditRows(page)).map((r) => r.operation);
    expect(ops).toContain('RotateKey');
    expect(ops).toContain('ReEncrypt');
    expect(ops).toContain('ScheduleKeyDeletion');
    await expect(page.locator('.audit-status')).toHaveText(/Chain valid/);
    expect(await auditCount(page)).toBe((await auditRows(page)).length);
  });

  test('the request-flow tabs switch the documented KMS call sequence', async ({ page }) => {
    await load(page);
    await openDeeper(page);
    await expect(page.locator('.flow-btn')).toHaveCount(4);
    await expect(page.locator('.flow-btn[data-flow="GenerateDataKey"]')).toHaveAttribute(
      'aria-pressed',
      'true',
    );

    await page.locator('.flow-btn[data-flow="Decrypt"]').click();
    await expect(page.locator('.flow-btn[data-flow="Decrypt"]')).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    await expect(page.locator('.flow-btn[data-flow="GenerateDataKey"]')).toHaveAttribute(
      'aria-pressed',
      'false',
    );
    await expect(page.locator('.flow-list li')).toHaveCount(4);
    await expect(page.locator('.flow-list li').first()).toContainText(
      'Client -> Storage: read envelope',
    );
  });

  test('Reset clears keys, envelopes and the audit log', async ({ page }) => {
    await load(page);
    await createKek(page);
    await seal(page, PLAINTEXT, CONTEXT);
    expect(await auditCount(page)).toBeGreaterThan(0);

    await page.locator('#reset-btn').click();
    await expect(page.locator('.key-status-value')).toHaveText('none');
    await expect(page.locator('.key-status')).toHaveAttribute('data-state', 'empty');
    await expect(page.locator('.key-status-meta')).toHaveText('0 envelopes');
    await expect(page.locator('.audit-panel .empty-title')).toHaveText('No entries yet');
    await expect(page.locator('.hierarchy-panel .empty-title')).toHaveText('No KEKs yet');
    await expect(page.locator('.wrap-viz .empty-title')).toHaveText('Nothing sealed yet');
    await expect(page.locator('.insp-grid')).toHaveCount(0);

    for (const id of ['#seal-btn', '#open-btn', '#open-evil-btn', '#rotate-btn', '#rewrap-btn']) {
      await expect(page.locator(id)).toBeDisabled();
    }
    await expect(page.locator('#create-key')).toBeEnabled();
  });
});

test('stolen KEK copies survive re-wrap; tenant isolation contains exposure', async ({ page }) => {
  await page.goto('.');
  const lab = page.locator('#compromise-lab');
  await lab.locator('#compromise-run').click();
  const rows = lab.locator('tbody tr');
  await expect(rows).toHaveCount(4);
  await expect(rows.nth(2).locator('td')).toHaveText(['2/4', '0/4', '2/4', '0/4', '4/4']);
  await expect(rows.nth(3).locator('td')).toHaveText(['2/4', '0/4', '0/4', '0/4', '4/4']);
  await expect(lab).toContainText('cannot erase the attacker’s archived plaintext');
  await lab.locator('select').selectOption('shared');
  await expect(rows).toHaveCount(0);
  await expect(lab).toContainText('Previous results retired');
  await lab.locator('#compromise-run').click();
  await expect(rows).toHaveCount(4);
  await expect(rows.nth(1).locator('td')).toHaveText(['4/4', '4/4', '4/4', '0/4', '4/4']);
  await expect(rows.nth(2).locator('td')).toHaveText(['4/4', '0/4', '4/4', '0/4', '4/4']);
});

test.describe('Key-handle API claims', () => {
  async function load(page: Page): Promise<void> {
    await page.goto('.');
    await page.locator('#deeper-summary').click();
    await expect(page.locator('#key-handles-heading')).toBeVisible();
  }

  async function run(page: Page, legitimate = false): Promise<void> {
    const button = page.locator(legitimate ? '#handle-legitimate' : '#handle-attack');
    await button.click();
    await expect(button).toBeEnabled();
  }

  async function runUnsafe(page: Page): Promise<void> {
    await page.locator('#handle-policy').selectOption('mutable-usages');
    await run(page);
  }

  async function displayedChallenge(page: Page): Promise<Record<string, string>> {
    await page.locator('#handle-wire-details summary').click();
    const values: Record<string, string> = {};
    for (const name of ['iv', 'ciphertext', 'tag', 'aad']) {
      const field = page.locator(`#handle-challenge-${name}`);
      await expect(field).toBeVisible();
      values[name] = (await field.innerText()).trim();
    }
    return values;
  }

  test('KHI-01 fixed roles refuse the transition while protected unwrap still works', async ({
    page,
  }) => {
    await load(page);
    await expect(page.locator('#handle-policy')).toHaveValue('fixed-roles');
    await expect(page.locator('#handle-target')).toHaveValue('wrappable');
    await run(page);
    await expect(
      page.locator('#handle-outcome'),
      'KHI-01 fixed roles must block the executed trace',
    ).toHaveAttribute('data-outcome', 'blocked-role');
    await expect(page.locator('[data-operation="ReadValue"]')).toContainText('SENSITIVE_VALUE');
    await expect(page.locator('[data-operation="WrapKey"] code')).toHaveText('OK');
    await expect(page.locator('[data-operation="AddDecryptPermission"] code')).toHaveText(
      'ROLE_LOCKED',
    );
    await expect(page.locator('[data-operation="Decrypt"] code')).toHaveText(
      'OPERATION_NOT_PERMITTED',
    );
    await expect(page.locator('[data-key-role="wrapping-key"] .handle-decrypt')).toHaveText('no');
    await expect(page.locator('#handle-escaped-key')).toHaveCount(0);
    await run(page, true);
    await expect(page.locator('#handle-outcome')).toHaveAttribute(
      'data-outcome',
      'protected-handle',
    );
    await expect(page.locator('[data-operation="ReadRestoredValue"]')).toContainText(
      'SENSITIVE_VALUE',
    );
    await expect(page.locator('#handle-proof')).toContainText(
      'Sensitive: true · Extractable: false',
    );
    const recovered = await page.locator('#handle-legitimate-message').innerText();
    expect(recovered, 'KHI-01 protected handle must recover the exact rendered challenge').toBe(
      await page.locator('#handle-expected-plaintext').textContent(),
    );
  });

  test('KHI-02 nonextractable targets refuse wrapping under both policies', async ({ page }) => {
    await load(page);
    await page.locator('#handle-target').selectOption('nonextractable');
    for (const policy of ['fixed-roles', 'mutable-usages']) {
      await page.locator('#handle-policy').selectOption(policy);
      await run(page);
      await expect(
        page.locator('#handle-outcome'),
        `KHI-02 nonextractability must stop wrapping under ${policy}`,
      ).toHaveAttribute('data-outcome', 'blocked-target');
      await expect(page.locator('[data-operation="WrapKey"] code')).toHaveText(
        'KEY_NOT_EXTRACTABLE',
      );
      await expect(page.locator('[data-operation="AddDecryptPermission"]')).toHaveCount(0);
      await expect(page.locator('#handle-wrapped')).toHaveCount(0);
      await expect(page.locator('#handle-escaped-key')).toHaveCount(0);
    }
  });

  test('KHI-03 the displayed escaped bytes independently open the displayed challenge', async ({
    page,
  }) => {
    await load(page);
    await runUnsafe(page);
    await expect(page.locator('#handle-outcome')).toHaveAttribute('data-outcome', 'exposed');
    await expect(page.locator('#handle-status')).toContainText('KEY EXPOSED: 32 bytes');
    await expect(page.locator('[data-key-role="wrapping-key"] .handle-decrypt')).toHaveText('yes');
    for (const operation of ['WrapKey', 'AddDecryptPermission', 'Decrypt', 'OpenOutsideToken']) {
      await expect(page.locator(`[data-operation="${operation}"] code`)).toHaveText('OK');
    }
    const escaped = (await page.locator('#handle-escaped-key').innerText()).trim();
    expect(escaped, 'KHI-03 escaped AES-256 key must contain 32 actual bytes').toMatch(
      /^[a-f0-9]{64}$/,
    );
    const challenge = await displayedChallenge(page);
    const key = await webcrypto.subtle.importKey(
      'raw',
      Buffer.from(escaped, 'hex'),
      'AES-GCM',
      false,
      ['decrypt'],
    );
    // Independent Node WebCrypto, using only page-rendered bytes, never an app verifier.
    let opened: ArrayBuffer | undefined;
    let failure: unknown;
    try {
      opened = await webcrypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: Buffer.from(challenge.iv, 'hex'),
          additionalData: Buffer.from(challenge.aad, 'hex'),
          tagLength: 128,
        },
        key,
        Buffer.from(challenge.ciphertext + challenge.tag, 'hex'),
      );
    } catch (error) {
      failure = error;
    }
    expect(
      failure,
      'KHI-03 displayed escaped key must authenticate the independently opened challenge',
    ).toBeUndefined();
    const plaintext = Buffer.from(opened!).toString('utf8');
    expect(
      plaintext,
      'KHI-03 independent plaintext must equal the expected synthetic message',
    ).toBe(await page.locator('#handle-expected-plaintext').innerText());
    expect(plaintext).toBe(await page.locator('#handle-recovered-message').innerText());
    expect((await page.locator('#handle-wrapped').innerText()).length).toBe(80);
  });

  test('KHI-04 successful primitive checks retain a visible key-confidentiality limitation', async ({
    page,
  }) => {
    await load(page);
    await runUnsafe(page);
    await expect(page.locator('#handle-outcome')).toHaveAttribute('data-outcome', 'exposed');
    await expect(page.locator('#handle-policy-note')).toContainText('Intentionally unsafe');
    for (const operation of ['WrapKey', 'AddDecryptPermission', 'Decrypt', 'OpenOutsideToken']) {
      await expect(
        page.locator(`[data-operation="${operation}"] code`),
        `KHI-04 ${operation} must succeed in the disclosure fixture`,
      ).toHaveText('OK');
    }
    await expect(
      page.locator('#handle-limit'),
      'KHI-04 exposure limitation must remain visible after a successful primitive trace',
    ).toHaveText(
      'Valid cryptographic checks do not prevent key disclosure when this API permits conflicting operations.',
    );
    await expect(page.locator('#handle-limit')).toBeVisible();
    await expect(page.locator('#handle-scope')).toContainText(
      'internally generated, nonexportable wrapping keys',
    );
    await expect(page.locator('#handle-scope')).toContainText(
      'General import, copy, derive and hardware isolation are outside this model',
    );
    const tone = await page
      .locator('#handle-status')
      .evaluate((element) => getComputedStyle(element).color);
    const alarm = await page.evaluate(() =>
      getComputedStyle(document.documentElement).getPropertyValue('--crimson').trim(),
    );
    const normalized = await page.evaluate((color) => {
      const temporary = document.createElement('span');
      temporary.style.color = color;
      document.body.append(temporary);
      const result = getComputedStyle(temporary).color;
      temporary.remove();
      return result;
    }, alarm);
    expect(tone).toBe(normalized);
  });

  test('KHI-05 option changes retire results, same options preserve them, resets replace handles', async ({
    page,
  }) => {
    await load(page);
    await runUnsafe(page);
    const originalKey = await page.locator('#handle-escaped-key').innerText();
    const originalHandle = await page
      .locator('[data-key-role="wrapping-key"] .handle-id')
      .innerText();
    await page.locator('#handle-policy').selectOption('mutable-usages');
    await page.locator('#handle-target').selectOption('wrappable');
    await expect(page.locator('#handle-escaped-key')).toHaveText(originalKey);
    await page.locator('#create-key').click();
    await expect(page.locator('#handle-escaped-key')).toHaveText(originalKey);
    await page.locator('#handle-policy').selectOption('fixed-roles');
    await expect(page.locator('#handle-outcome')).toHaveAttribute('data-outcome', 'ready');
    await expect(page.locator('#handle-escaped-key')).toHaveCount(0);
    await expect(page.locator('#handle-trace li')).toHaveCount(0);
    await expect(page.locator('#handle-wire-details')).toHaveCount(0);
    await runUnsafe(page);
    await page.locator('#handle-target').selectOption('nonextractable');
    await expect(page.locator('#handle-status')).toContainText('Previous results retired');
    await expect(page.locator('#handle-escaped-key')).toHaveCount(0);
    await page.locator('#handle-reset').click();
    await expect(page.locator('#handle-reset')).toBeFocused();
    await expect(page.locator('[data-key-role="wrapping-key"] .handle-id')).not.toHaveText(
      originalHandle,
    );
    await page.locator('#reset-btn').click();
    await expect(page.locator('#handle-policy')).toHaveValue('fixed-roles');
    await expect(page.locator('#handle-target')).toHaveValue('wrappable');
    await expect(page.locator('#handle-trace li')).toHaveCount(0);
  });
});

test.describe('Bounded key-handle state-search claims', () => {
  async function loadSearch(page: Page): Promise<void> {
    await page.goto('.');
    await page.locator('#deeper-summary').click();
    await expect(page.locator('#state-search-heading')).toBeVisible();
  }

  async function runSearch(page: Page): Promise<void> {
    const button = page.locator('#state-search-run');
    await button.click();
    await expect(button).toBeEnabled();
  }

  async function displayedSearchChallenge(page: Page): Promise<Record<string, string>> {
    const values: Record<string, string> = {};
    for (const name of ['iv', 'ciphertext', 'tag', 'aad']) {
      const field = page.locator(`#state-search-challenge-${name}`);
      await expect(field).toBeVisible();
      values[name] = (await field.innerText()).trim();
    }
    return values;
  }

  test('KHS-01 fixed templates exhaust all three displayed bounded presets', async ({ page }) => {
    await loadSearch(page);
    await expect(page.locator('#state-search-policy')).toHaveValue('fixed-template');
    for (const scenario of ['known-key-import', 'same-value-handles', 'mutable-role']) {
      await page.locator('#state-search-scenario').selectOption(scenario);
      await runSearch(page);
      await expect(
        page.locator('#state-search-outcome'),
        `KHS-01 fixed ${scenario} search must complete without a disclosure witness`,
      ).toHaveAttribute('data-outcome', 'protected');
      await expect(page.locator('#state-search-status')).toContainText(
        'No disclosure found in all',
      );
      await expect(page.locator('#state-search-status')).toContainText(
        'through 4 successful API calls',
      );
      await expect(page.locator('#state-search-complete')).toContainText(
        'Complete within these bounds',
      );
      await expect(page.locator('#state-search-witness li')).toHaveCount(0);
      await expect(page.locator('#state-search-escaped-key')).toHaveCount(0);
    }
  });

  test('KHS-02 the searched known-key import witness recovers a real target', async ({ page }) => {
    await loadSearch(page);
    await page.locator('#state-search-policy').selectOption('per-handle-templates');
    await runSearch(page);
    await expect(page.locator('#state-search-outcome')).toHaveAttribute('data-outcome', 'exposed');
    await expect(page.locator('#state-search-status')).toContainText(
      'DISCLOSURE WITNESS FOUND at depth 3',
    );
    await expect(page.locator('#state-search-witness li')).toHaveCount(3);
    await expect(page.locator('#state-search-witness li').nth(0)).toContainText('EncryptKnown');
    await expect(page.locator('#state-search-witness li').nth(1)).toContainText('kw-wrap-only');
    await expect(page.locator('#state-search-witness li').nth(2)).toContainText('WrapKey');

    const escaped = (await page.locator('#state-search-escaped-key').innerText()).trim();
    expect(escaped, 'KHS-02 must print the 32 recovered target bytes').toMatch(/^[a-f0-9]{64}$/);
    const challenge = await displayedSearchChallenge(page);
    const key = await webcrypto.subtle.importKey(
      'raw',
      Buffer.from(escaped, 'hex'),
      'AES-GCM',
      false,
      ['decrypt'],
    );
    let opened: ArrayBuffer | undefined;
    let failure: unknown;
    try {
      opened = await webcrypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: Buffer.from(challenge.iv, 'hex'),
          additionalData: Buffer.from(challenge.aad, 'hex'),
          tagLength: 128,
        },
        key,
        Buffer.from(challenge.ciphertext + challenge.tag, 'hex'),
      );
    } catch (error) {
      failure = error;
    }
    expect(
      failure,
      'KHS-02 displayed escaped key must authenticate the independently opened challenge',
    ).toBeUndefined();
    expect(
      Buffer.from(opened!).toString('utf8'),
      'KHS-02 independent plaintext must equal the displayed expected message',
    ).toBe(await page.locator('#state-search-expected-plaintext').innerText());
  });

  test('KHS-03 same-value search uses two distinct handles and conflicting roles', async ({
    page,
  }) => {
    await loadSearch(page);
    await page.locator('#state-search-scenario').selectOption('same-value-handles');
    await page.locator('#state-search-policy').selectOption('per-handle-templates');
    await runSearch(page);
    await expect(
      page.locator('#state-search-status'),
      'KHS-03 equal-value handles with distinct templates must produce the depth-four witness',
    ).toContainText('DISCLOSURE WITNESS FOUND at depth 4');
    await expect(page.locator('#state-search-witness li')).toHaveCount(4);
    const trace = await page.locator('#state-search-witness li').allInnerTexts();
    expect(trace.filter((line) => line.includes('UnwrapAs'))).toHaveLength(2);
    expect(trace.some((line) => line.includes('kw-wrap-only'))).toBe(true);
    expect(trace.some((line) => line.includes('kw-decrypt-only'))).toBe(true);
    await expect(
      page.locator('#state-search-symbolic-alias-proof'),
      'KHS-03 symbolic terminal state must retain two equal-value handle objects',
    ).toContainText('retained 2 distinct opaque-pivot handles');
    await expect(page.locator('#state-search-symbolic-alias-proof')).toContainText('KW_WRAP_KEY');
    await expect(page.locator('#state-search-symbolic-alias-proof')).toContainText(
      'KW_DECRYPT_BYTES',
    );
    await expect(page.locator('#state-search-alias-proof')).toContainText('Distinct handles');
    await expect(page.locator('#state-search-alias-proof')).toContainText(
      'contained equal key bytes',
    );
    await expect(page.locator('#state-search-escaped-key')).toHaveText(/^[a-f0-9]{64}$/);
  });

  test('KHS-04 bounds, attacker model, and non-proof limitation remain visible', async ({
    page,
  }) => {
    await loadSearch(page);
    await expect(page.locator('.state-search-bounds')).toContainText(
      '4 successful API calls, breadth first',
    );
    await expect(page.locator('.state-search-bounds')).toContainText(
      'at most 4 handles and 4 blobs',
    );
    await expect(page.locator('.state-search-bounds')).toContainText(
      '50,000 retained non-witness states',
    );
    await expect(page.locator('#state-search-knowledge')).toContainText(
      'raw caller-known-key bytes',
    );
    await expect(page.locator('#state-search-rules li')).toHaveCount(6);
    await expect(page.locator('#state-search-invariant')).toContainText(
      'protected-target not in attacker-known raw values',
    );
    await expect(
      page.locator('#state-search-limit'),
      'KHS-04 bounded-search limitation must stay visible',
    ).toContainText('not a PKCS #11 implementation');
    await expect(page.locator('#state-search-limit')).toContainText('or security proof');
    await expect(page.locator('#state-search-scope')).toContainText(
      'distinct objects containing equal key bytes',
    );
    await expect(page.locator('#state-search-scope')).toContainText(
      'caller-selected role metadata is outside that blob',
    );
  });

  test('KHS-05 option changes and resets retire evidence', async ({ page }) => {
    await loadSearch(page);
    await page.locator('#state-search-policy').selectOption('per-handle-templates');
    await runSearch(page);
    const escaped = await page.locator('#state-search-escaped-key').innerText();
    await page.locator('#state-search-policy').selectOption('per-handle-templates');
    await expect(page.locator('#state-search-escaped-key')).toHaveText(escaped);
    await page.locator('#create-key').click();
    await expect(page.locator('#state-search-escaped-key')).toHaveText(escaped);
    await page.locator('#state-search-scenario').selectOption('same-value-handles');
    await expect(
      page.locator('#state-search-outcome'),
      'KHS-05 changing the preset must retire the prior witness',
    ).toHaveAttribute('data-outcome', 'ready');
    await expect(page.locator('#state-search-status')).toContainText('Previous result retired');
    await expect(page.locator('#state-search-witness li')).toHaveCount(0);
    await expect(page.locator('#state-search-escaped-key')).toHaveCount(0);
    await page.locator('#state-search-reset').click();
    await expect(page.locator('#state-search-reset')).toBeFocused();
    await expect(page.locator('#state-search-scenario')).toHaveValue('known-key-import');
    await expect(page.locator('#state-search-policy')).toHaveValue('fixed-template');
    await expect(page.locator('#state-search-cap')).toHaveValue('50000');

    await page.locator('#state-search-policy').selectOption('per-handle-templates');
    await runSearch(page);
    await expect(page.locator('#state-search-outcome')).toHaveAttribute('data-outcome', 'exposed');
    await expect(page.locator('#state-search-escaped-key')).toHaveCount(1);
    await page.locator('#reset-btn').click();
    await expect(page.locator('#state-search-status')).toHaveText(
      'Not run. Choose a preset and policy, then start the explorer.',
    );
    await expect(page.locator('#state-search-outcome')).toHaveAttribute('data-outcome', 'ready');
    await expect(page.locator('#state-search-escaped-key')).toHaveCount(0);
    await expect(page.locator('#state-search-scenario')).toHaveValue('known-key-import');
    await expect(page.locator('#state-search-policy')).toHaveValue('fixed-template');
    await expect(page.locator('#state-search-cap')).toHaveValue('50000');
  });

  test('KHS-06 a state-cap cutoff is incomplete and never relabeled as no witness', async ({
    page,
  }) => {
    await loadSearch(page);
    await page.locator('#state-search-cap').selectOption('1');
    await runSearch(page);
    await expect(page.locator('#state-search-outcome')).toHaveAttribute(
      'data-outcome',
      'incomplete',
    );
    await expect(
      page.locator('#state-search-status'),
      'KHS-06 hitting the selected state cap must be reported as incomplete',
    ).toContainText('SEARCH INCOMPLETE');
    await expect(page.locator('#state-search-status')).toContainText(
      '1 retained-non-witness-state cap',
    );
    await expect(page.locator('#state-search-status')).not.toContainText('No disclosure found');
    await expect(page.locator('#state-search-witness li')).toHaveCount(0);
    await expect(page.locator('#state-search-escaped-key')).toHaveCount(0);
  });
});

test('key retirement moves every envelope and keeps the replacement active', async ({ page }) => {
  await load(page);
  await resetAll(page);
  await page.locator('.preset-btn[data-preset="hello"]').click();
  await page.locator('#seal-btn').click();
  await expect(page.locator('.key-status-meta')).toHaveText('2 envelopes');
  await page.locator('.preset-btn[data-preset="breach"]').click();
  await expect(page.locator('.timeline li').last()).toContainText('moved 2 envelope(s)');
  await expect(page.getByText(/· no active version/)).toBeVisible();
  await page.locator('#seal-btn').click();
  await expect(page.locator('.key-status-meta')).toHaveText('3 envelopes');
});
