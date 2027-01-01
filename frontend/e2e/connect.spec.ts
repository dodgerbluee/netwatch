import { expect, test, type Browser, type Page } from '@playwright/test';

const PASSWORD = 'browser-fixture-only';
const PROVIDER = 'http://127.0.0.1:' + (Number(process.env['NETWATCH_UI_PORT'] || 18099) + 1);
const NAME = 'Invented ID';

async function signIn(page: Page, path: string): Promise<void> {
  await page.goto(path);
  await page.getByLabel('Username').fill('operator');
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.waitForURL(url => url.pathname !== '/login');
}

/** A new browser in which this person is signed in at the provider and comes to Netwatch. */
async function arrive(browser: Browser, sub: string, username: string, width = 390, colorScheme: 'light' | 'dark' = 'light'): Promise<Page> {
  const page = await (await browser.newContext({ viewport: { width, height: 844 }, colorScheme })).newPage();
  await page.request.post(`${PROVIDER}/person/${sub}/${username}`);
  await page.goto('/login');
  await page.getByRole('link', { name: 'Sign in with ' + NAME }).click();
  return page;
}

test('single sign-on connects to an account that exists already', async ({ page, browser }, testInfo) => {
  test.setTimeout(90_000);
  await signIn(page, '/admin/sign-in');
  await page.getByRole('button', { name: 'Add provider' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name on the button').fill(NAME);
  await dialog.getByLabel('Address', { exact: true }).fill(PROVIDER);
  await dialog.getByLabel('Client ID').fill('netwatch');
  await dialog.getByLabel('Client secret').fill('invented-secret');
  await dialog.getByRole('switch', { name: 'Create accounts' }).check();
  await dialog.getByLabel('Your current password').fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Add provider' }).click();
  await expect(dialog).toHaveCount(0);

  // The page itself, at both sizes and in both themes, empty and with an error.
  for (const width of [390, 1280]) for (const theme of ['light', 'dark'] as const) {
    const guest = await arrive(browser, 's-look', 'viewer', width, theme);
    await expect(guest.getByRole('heading', { name: 'Connect your account' })).toBeVisible();
    await expect(guest.getByText('An account named viewer already exists. Enter its password to connect it.')).toBeVisible();
    await expect(guest.getByLabel('Password')).toBeFocused();
    await guest.screenshot({ path: testInfo.outputPath(`connect-${width}-${theme}.png`) });
    await guest.getByLabel('Password').fill('wrong');
    await guest.keyboard.press('Enter');
    await expect(guest.getByRole('alert')).toHaveText('That password is not right.');
    const problems = await guest.evaluate(() => {
      const small = [...document.querySelectorAll('main button, main input:not([hidden]), main select')].filter(e => e.getBoundingClientRect().height < 43.5);
      return [document.documentElement.scrollWidth > innerWidth ? 'scrolls sideways' : '', ...small.map(e => 'small: ' + e.outerHTML)].filter(Boolean);
    });
    expect(problems).toEqual([]);
    await guest.screenshot({ path: testInfo.outputPath(`wrong-${width}-${theme}.png`) });
    await guest.getByRole('button', { name: 'Cancel' }).click();
    await expect(guest.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    await guest.goto('/auth/oidc/connect');
    await expect(guest.getByRole('alert')).toContainText('Please try again');
    await guest.context().close();
  }

  // The right password, then straight in from another browser, also with another case or name.
  const first = await arrive(browser, 's-1', 'VIEWER');
  await first.getByLabel('Password').fill(PASSWORD);
  await first.getByRole('button', { name: 'Connect and sign in' }).click();
  await expect(first.getByRole('heading', { name: 'Devices' })).toBeVisible();
  const next = await arrive(browser, 's-1', 'renamed');
  await expect(next.getByRole('heading', { name: 'Devices' })).toBeVisible();

  // Someone else with that name, and an account that has no password.
  const other = await arrive(browser, 's-2', 'viewer');
  await expect(other.getByRole('alert')).toContainText('already connected to another single sign-on');
  await other.screenshot({ path: testInfo.outputPath('taken.png') });
  const passwordless = await arrive(browser, 's-3', 'sam');
  await expect(passwordless.getByRole('alert')).toContainText('has no password');
  // A name nobody has here still gets an account.
  const newcomer = await arrive(browser, 's-4', 'casey-new');
  await expect(newcomer.getByRole('heading', { name: 'Devices' })).toBeVisible();

  // An administrator disconnects someone: they are out everywhere, and need their password to come back.
  await page.goto('/admin/users');
  await page.getByRole('button', { name: 'Edit sam' }).click();
  await expect(dialog.getByText("Set a password first, or they can't get in", { exact: true })).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Disconnect single sign-on' })).toBeDisabled();
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: 'Edit Jamie' }).click();
  const form = page.getByRole('dialog', { name: 'Edit Jamie' });
  await expect(form.getByText('They can also sign in with their password')).toBeVisible();
  await form.getByLabel('Name', { exact: true }).fill('Jamie B');
  await form.getByRole('button', { name: 'Disconnect single sign-on' }).click();
  await page.getByRole('dialog', { name: 'Disconnect single sign-on for Jamie?' }).getByRole('button', { name: 'Disconnect', exact: true }).click();
  await expect(page.getByText('Single sign-on is disconnected')).toBeVisible();
  await expect(form.getByText('Single sign-on')).toHaveCount(0);
  await expect(form.getByLabel('Name', { exact: true })).toHaveValue('Jamie B');
  await expect(form.getByLabel('Name', { exact: true })).toBeFocused();
  await page.keyboard.press('Escape');
  await page.getByRole('dialog', { name: 'Discard changes?' }).getByRole('button', { name: 'Discard changes' }).click();
  for (const guest of [first, next]) {
    await guest.goto('/settings/account');
    await expect(guest).toHaveURL(/\/login/);
  }
  await first.request.post(`${PROVIDER}/person/s-1/viewer`);
  await first.getByRole('link', { name: 'Sign in with ' + NAME }).click();
  await first.getByLabel('Password').fill(PASSWORD);
  await first.getByRole('button', { name: 'Connect and sign in' }).click();
  await expect(first).not.toHaveURL(/login|connect/);

  // Leave things as they were for the other tests.
  await page.goto('/admin/users');
  await expect(page.locator('.user-row')).toHaveCount(4);
  await page.getByRole('button', { name: 'Edit casey-new' }).click();
  await dialog.getByRole('button', { name: 'Delete user' }).click();
  await page.getByRole('dialog', { name: 'Delete casey-new?' }).getByRole('button', { name: 'Delete user' }).click();
  await expect(dialog).toHaveCount(0);
  await first.goto('/settings/account');
  await first.getByRole('button', { name: /disconnect/i }).click();
  await first.getByLabel('Current password').fill(PASSWORD);
  await first.getByRole('dialog').getByRole('button', { name: /disconnect/i }).click();
  await expect(first.getByRole('dialog')).toHaveCount(0);
  await page.goto('/admin/sign-in');
  await page.getByRole('button', { name: 'Remove ' + NAME }).click();
  await dialog.getByRole('button', { name: 'Remove' }).click();
  await expect(page.getByText('Add an OpenID Connect provider, such as Authentik')).toBeVisible();
});
