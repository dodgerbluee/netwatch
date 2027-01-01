import { AxeBuilder } from '@axe-core/playwright';
import { expect, test, type Browser, type Page } from '@playwright/test';

const PASSWORD = 'browser-fixture-only';
const PROVIDER = 'http://127.0.0.1:' + (Number(process.env['NETWATCH_UI_PORT'] || 18099) + 1);
const SECOND = PROVIDER.replace(/\d+$/, port => String(Number(port) + 1));
const NAME = 'Invented ID';

async function signIn(page: Page, path: string): Promise<void> {
  await page.goto(path);
  await page.getByLabel('Username').fill('operator');
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.waitForURL(url => url.pathname !== '/login');
}

async function addProvider(page: Page, name: string, address: string): Promise<void> {
  await page.getByRole('button', { name: 'Add provider' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name on the button').fill(name);
  await dialog.getByLabel('Address', { exact: true }).fill(address);
  await dialog.getByLabel('Client ID').fill('netwatch');
  await dialog.getByLabel('Client secret').fill('invented-secret');
  await dialog.getByRole('switch', { name: 'Create accounts' }).check();
  await dialog.getByLabel('Your current password').fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Add provider' }).click();
  await expect(dialog).toHaveCount(0);
}

/** A new browser in which this person is signed in at the provider and comes to Netwatch. */
async function arrive(browser: Browser, sub: string, username: string, width = 390, colorScheme: 'light' | 'dark' = 'light', name = NAME): Promise<Page> {
  const page = await (await browser.newContext({ viewport: { width, height: 844 }, colorScheme })).newPage();
  await page.request.post(`${PROVIDER}/person/${sub}/${username}`);
  await page.goto('/login');
  await page.getByRole('link', { name: 'Sign in with ' + name }).click();
  return page;
}

test('single sign-on connects to an account that exists already', async ({ page, browser }, testInfo) => {
  test.setTimeout(90_000);
  await signIn(page, '/admin/sign-in');
  await addProvider(page, NAME, PROVIDER);
  const dialog = page.getByRole('dialog');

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
  await expect(other.getByRole('alert')).toContainText('already connected to someone else at that service');
  await other.screenshot({ path: testInfo.outputPath('taken.png') });
  const passwordless = await arrive(browser, 's-3', 'sam');
  await expect(passwordless.getByRole('alert')).toContainText('has no password');
  // A name nobody has here still gets an account.
  const newcomer = await arrive(browser, 's-4', 'casey-new');
  await expect(newcomer.getByRole('heading', { name: 'Devices' })).toBeVisible();

  // An administrator disconnects someone: they are out everywhere, and need their password to come back.
  await page.goto('/admin/users');
  await page.getByRole('button', { name: 'Edit casey-new' }).click();
  await expect(dialog.getByText("Set a password first, or they can't get in", { exact: true })).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Disconnect ' + NAME })).toBeDisabled();
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: 'Edit Jamie' }).click();
  const form = page.getByRole('dialog', { name: 'Edit Jamie' });
  await expect(form.getByText('They can also sign in with their password')).toBeVisible();
  await form.getByLabel('Name', { exact: true }).fill('Jamie B');
  await form.getByRole('button', { name: 'Disconnect ' + NAME }).click();
  await page.getByRole('dialog', { name: `Disconnect ${NAME} for Jamie?` }).getByRole('button', { name: 'Disconnect', exact: true }).click();
  await expect(page.getByText(NAME + ' is disconnected')).toBeVisible();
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
  await first.getByRole('button', { name: 'Disconnect ' + NAME }).click();
  await first.getByLabel('Current password').fill(PASSWORD);
  await first.getByRole('dialog').getByRole('button', { name: /disconnect/i }).click();
  await expect(first.getByRole('dialog')).toHaveCount(0);
  await page.goto('/admin/sign-in');
  await page.getByRole('button', { name: 'Remove ' + NAME }).click();
  await dialog.getByRole('button', { name: 'Remove' }).click();
  await expect(page.getByText('Add an OpenID Connect provider, such as Authentik')).toBeVisible();
});

test('someone connects two providers, and removing one leaves the other', async ({ page, browser }, testInfo) => {
  test.setTimeout(120_000);
  const [home, work, spare] = ['Home login', 'Work login', 'Spare login'];
  const sizes = [390, 1280].flatMap(width => (['light', 'dark'] as const).map(theme => ({ width, theme })));
  /** The same screen at both sizes and in both themes. Nothing may scroll sideways. */
  const shots = async (at: Page, what: string) => {
    const before = at.viewportSize()!;
    for (const { width, theme } of sizes) {
      await at.setViewportSize({ width, height: 900 });
      await at.emulateMedia({ colorScheme: theme });
      const problems = await at.evaluate(() => [document.documentElement, ...document.querySelectorAll('dialog[open] .modal-body, .connections')]
        .filter(e => e.scrollWidth > e.clientWidth + 1).map(e => 'scrolls sideways: ' + e.className));
      // Big enough to press, and on one line.
      const odd = await at.locator('.connections button').evaluateAll(all => all.map(e => e.getBoundingClientRect().height)
        .filter(height => height < (innerWidth > 600 ? 39.5 : 43.5) || height > 50));
      expect([problems, odd]).toEqual([[], []]);
      const { violations } = await new AxeBuilder({ page: at }).analyze();
      expect.soft(violations.map(found => found.id + ': ' + found.nodes.map(node => node.target.join(' ')).join(', ')), what).toEqual([]);
      await at.locator('.sso').last().evaluate(e => e.scrollIntoView({ block: 'end' }), null, { timeout: 500 }).catch(() => {});
      await at.screenshot({ path: testInfo.outputPath(`${width}-${theme}-${what}.png`) });
    }
    await at.setViewportSize(before);
  };
  await signIn(page, '/admin/sign-in');
  await addProvider(page, home, PROVIDER);
  await addProvider(page, work, SECOND);
  const dialog = page.getByRole('dialog');

  // Two buttons cannot have the same name.
  await page.getByRole('button', { name: 'Edit ' + work }).click();
  await dialog.getByLabel('Name on the button').fill('home login');
  await dialog.getByRole('button', { name: 'Save provider' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('Another provider has that name. Choose another.');
  await dialog.getByLabel('Name on the button').fill(work);
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(dialog).toHaveCount(0);

  // In the order they were added.
  const guest = await (await browser.newContext({ viewport: { width: 390, height: 844 } })).newPage();
  await guest.goto('/login');
  await expect(guest.getByRole('link', { name: 'Sign in with' })).toHaveText(['Sign in with ' + home, 'Sign in with ' + work]);
  await shots(guest, 'sign-in');

  // Both services send the same subject here, and both belong to this one account.
  await guest.getByLabel('Username').fill('viewer');
  await guest.getByLabel('Password').fill(PASSWORD);
  await guest.getByRole('button', { name: 'Sign in', exact: true }).click();
  await guest.waitForURL(url => url.pathname !== '/login');
  await guest.goto('/settings/account');
  await expect(guest.getByText('You have not connected any yet.')).toBeVisible();
  await shots(guest, 'account-none');
  const rows = guest.getByRole('table', { name: 'Connected providers' }).getByRole('row');
  for (const [name, address] of [[home, PROVIDER], [work, SECOND]]) {
    await guest.request.post(`${address}/person/s-1/viewer`);
    await guest.getByRole('button', { name: 'Connect ' + name, exact: true }).click();
    await guest.getByLabel('Current password').fill(PASSWORD);
    await guest.getByRole('dialog').getByRole('button', { name: 'Connect', exact: true }).click();
    await expect(rows.filter({ hasText: name })).toContainText('Not yet');
    await expect(guest.getByRole('button', { name: 'Connect ' + name, exact: true })).toHaveCount(0);
  }
  await guest.request.post(`${PROVIDER}/person/s-1/viewer`);
  const again = await arrive(browser, 's-1', 'viewer', 390, 'light', home);
  await expect(again.getByRole('heading', { name: 'Devices' })).toBeVisible();
  await addProvider(page, spare, PROVIDER);
  await guest.reload();
  await expect(rows.filter({ hasText: home })).not.toContainText('Not yet');
  await expect(guest.getByRole('button', { name: 'Connect ' + spare })).toBeVisible();
  await shots(guest, 'account');
  await guest.getByRole('button', { name: 'Disconnect ' + work }).click();
  await expect(guest.getByRole('dialog', { name: `Disconnect ${work}?` })).toContainText('You will sign in with your password or another provider.');
  await shots(guest, 'account-disconnect');
  await guest.keyboard.press('Escape');

  // One that is off keeps its connections and says so.
  await page.getByRole('button', { name: 'Edit ' + work }).click();
  await dialog.getByRole('switch', { name: 'On', exact: true }).uncheck();
  await dialog.getByRole('button', { name: 'Save provider' }).click();
  await expect(dialog).toHaveCount(0);
  await guest.reload();
  await expect(rows.filter({ hasText: work })).toContainText('Off');

  await page.goto('/admin/users');
  await page.getByRole('button', { name: 'Edit Jamie' }).click();
  await expect(dialog.getByRole('table', { name: 'Connected providers' }).getByRole('row')).toHaveCount(3);
  await shots(page, 'person');
  await dialog.getByRole('button', { name: 'Disconnect ' + work }).click();
  await shots(page, 'person-disconnect');
  await page.getByRole('dialog', { name: `Disconnect ${work} for Jamie?` }).getByRole('button', { name: 'Disconnect', exact: true }).click();
  await expect(page.getByText(work + ' is disconnected')).toBeVisible();
  await expect(dialog.getByRole('table', { name: 'Connected providers' }).getByRole('row')).toHaveCount(2);
  await page.keyboard.press('Escape');

  // Someone who has only this provider is counted before it goes.
  const newcomer = await arrive(browser, 's-7', 'robin-new', 390, 'light', home);
  await expect(newcomer.getByRole('heading', { name: 'Devices' })).toBeVisible();
  await page.goto('/admin/sign-in');
  await shots(page, 'providers');
  await page.getByRole('button', { name: 'Remove ' + home }).click();
  await expect(dialog).toContainText('2 people are connected. Their connections are deleted, and they sign in with their password or another provider. '
    + 'Their accounts stay. To pause it, turn it off in Edit. 1 of them has no other way to sign in. Set a password for them in Users first.');
  await shots(page, 'remove');
  await dialog.getByRole('button', { name: 'Remove provider' }).click();
  await expect(page.getByText(home + ' was removed')).toBeVisible();
  await expect(newcomer.getByRole('heading', { name: 'Devices' })).toBeVisible();
  await newcomer.goto('/settings/account');
  await expect(newcomer.getByText('You have not connected any yet.')).toBeVisible();

  // The same provider again starts with nobody.
  await addProvider(page, home, PROVIDER);
  await page.getByRole('button', { name: 'Remove ' + home }).click();
  await expect(dialog).toContainText('Nobody is connected to it. To pause it, turn it off in Edit.');
  await dialog.getByRole('button', { name: 'Remove provider' }).click();
  await expect(dialog).toHaveCount(0);

  // Leave things as they were for the other tests.
  for (const name of [work, spare]) {
    await page.getByRole('button', { name: 'Remove ' + name }).click();
    await dialog.getByRole('button', { name: 'Remove provider' }).click();
    await expect(dialog).toHaveCount(0);
  }
  await page.goto('/admin/users');
  await page.getByRole('button', { name: 'Edit robin-new' }).click();
  await dialog.getByRole('button', { name: 'Delete user' }).click();
  await page.getByRole('dialog', { name: 'Delete robin-new?' }).getByRole('button', { name: 'Delete user' }).click();
  await expect(dialog).toHaveCount(0);
});
