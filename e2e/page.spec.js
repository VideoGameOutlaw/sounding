import { test, expect } from '@playwright/test';

const open = async (page) => {
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  await page.goto('/');
  await expect(page.locator('html')).toHaveAttribute('data-ready', 'yes', { timeout: 60000 });
  return errors;
};

// ink counts canvas pixels that differ from the background.
const ink = (page, id) => page.evaluate((i) => {
  const c = document.getElementById(i), d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
  let n = 0;
  for (let k = 0; k < d.length; k += 4) if (d[k] < 120 || d[k + 1] < 90) n++;
  return n;
}, id);

for (const [w, h] of [[375, 812], [1024, 768]]) {
  test(`layout at ${w} pixels with fallback fonts`, async ({ page }) => {
    await page.setViewportSize({ width: w, height: h });
    await page.addInitScript(() => {
      const s = document.createElement('style');
      s.textContent = '*{font-family:Verdana !important}';
      document.addEventListener('DOMContentLoaded', () => document.head.append(s));
    });
    const errors = await open(page);
    await page.getByRole('button', { name: 'Run 400 races' }).click();
    await expect(page.locator('#raceout')).toHaveAttribute('data-won', /\d+/);
    const over = await page.evaluate(() => {
      const bad = [];
      if (document.documentElement.scrollWidth > innerWidth) bad.push('page');
      for (const e of document.querySelectorAll('body *')) {
        const r = e.getBoundingClientRect();
        if (r.width && r.right > innerWidth + 1 && !e.closest('.skip')) bad.push(e.tagName + '#' + e.id + '.' + e.className);
      }
      return bad;
    });
    expect(over).toEqual([]);
    const split = await page.$$eval('button, label', (bs) => bs.filter((b) => b.clientWidth && b.scrollWidth > b.clientWidth + 1).map((b) => b.textContent));
    expect(split).toEqual([]);
    await expect.poll(() => page.locator('#chart circle').count()).toBeGreaterThan(3);
    expect(await page.locator('#trust rect').count()).toBeGreaterThan(3);
    expect(await ink(page, 'cache')).toBeGreaterThan(500);
    expect(await ink(page, 'racer')).toBeGreaterThan(500);
    await page.screenshot({ path: `../web/dist/shot-${w}.png`, fullPage: true });
    expect(errors).toEqual([]);
  });
}

test('signed name resolves securely and packets decode', async ({ page }) => {
  await open(page);
  await expect(page.locator('#verdict')).toHaveAttribute('data-status', 'secure');
  await page.getByRole('list').first().getByRole('button').first().click();
  await expect(page.getByLabel('Decoded packet')).toContainText(';; QUESTION');
});

test('broken DNSSEC highlights the failing link', async ({ page }) => {
  await open(page);
  await page.getByRole('combobox', { name: 'Chart', exact: true }).selectOption({ label: 'Broken signature: www.badsig.com.' });
  await expect(page.locator('#verdict')).toHaveAttribute('data-status', 'bogus');
  await expect(page.locator('#trust g[data-status="bogus"]')).toHaveCount(1);
  await expect(page.locator('#trustlist .bad')).toContainText('signature does not verify');
});

test('cache ages and stale data is served when servers vanish', async ({ page }) => {
  await open(page);
  const ttl = async () => Number((await page.locator('#cachelist li', { hasText: 'www.example.com. A' }).textContent()).match(/ (\d+)\/3600/)[1]);
  const before = await ttl();
  await page.getByRole('button', { name: 'Wait 1 minute' }).click();
  expect(await ttl()).toBe(before - 60);
  await page.getByRole('button', { name: 'Wait 1 hour' }).click();
  await page.getByRole('button', { name: 'Cut off example.com' }).click();
  await page.getByRole('button', { name: 'Take a sounding' }).click();
  await expect(page.locator('#verdict')).toContainText('stale');
});

test('keyboard reaches the controls', async ({ page }) => {
  await open(page);
  await page.keyboard.press('Tab');
  await page.keyboard.press('Tab');
  await expect(page.getByRole('textbox', { name: 'Name' })).toBeFocused();
  await page.getByRole('textbox', { name: 'Name' }).fill('nothing.example.com');
  await page.keyboard.press('Enter');
  await expect(page.locator('#verdict')).toHaveAttribute('data-rcode', 'NXDOMAIN');
});
