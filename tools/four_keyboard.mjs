import assert from 'node:assert/strict';

// Run on the existing synthetic Briefing page, before any selections or edits.
export async function testFourKeyboard(page) {
    assert.equal(new URL(page.url()).hostname,'127.0.0.1');
    const shell=page.locator('.d4.d4-synthetic');
    await shell.waitFor();
    const viewport=page.viewportSize();
    const initial=page.url();
    const button=(name,scope=shell)=>scope.getByRole('button',{name,exact:true});
    const focused=async locator=>{
        await locator.waitFor();
        assert(await locator.evaluate(el=>el===document.activeElement),'Expected focus on '+locator);
    };
    const main=async name=>{
        await focused(shell.getByRole('main',{name,exact:true}));
        assert.equal(await shell.getByRole('main').count(),1);
    };
    const press=key=>page.keyboard.press(key);
    const skip=shell.getByRole('link',{name:'Skip to main content'});
    await shell.locator('.d4-workspace').focus();
    await press('Shift+Tab');
    await focused(skip);
    assert(await skip.evaluate(el=>el.getBoundingClientRect().top>=0));
    await press('Enter');
    await main('Briefing');
    assert.equal(page.url(),initial,'Skipping navigation must preserve the review URL');
    for(const name of ['What did I inherit?','What depends on this?','What changed?','Environment changes','Index activity']) {
        await press('Tab');
        await focused(button(name));
    }
    await press('Tab');
    await focused(button('Trace dependencies'));

    const picker=shell.locator('.d4-scope>button');
    await picker.press('Enter');
    await press('Tab');
    await focused(shell.locator('.d4-pick select').first());
    await press('Escape');
    await focused(picker);
    assert.equal(await picker.getAttribute('aria-expanded'),'false');

    await page.setViewportSize({width:390,height:844});
    const nav=button('Navigation');
    const drawer=shell.getByRole('dialog',{name:'Navigation',exact:true});
    const close=button('Dismiss navigation',drawer);
    const account=button('Appearance settings',drawer);
    await picker.press('Enter');
    await nav.press('Enter');
    await focused(close);
    await press('Shift+Tab');
    await focused(account);
    await press('Tab');
    await focused(close);
    await press('Escape');
    await focused(nav);
    assert.equal(await picker.getAttribute('aria-expanded'),'true','Escape only dismisses the top dialog');
    await picker.press('Escape');
    await nav.press('Enter');
    await account.press('Enter');
    const settings=page.locator('.settings-modal-shell');
    await settings.waitFor();
    assert(await settings.evaluate(el=>el.contains(document.activeElement)));
    await press('Escape');
    await settings.waitFor({state:'hidden'});
    await focused(nav);

    await nav.press('Enter');
    await button('Overview',drawer).press('Enter');
    await main('Overview');
    await nav.press('Enter');
    await focused(close);
    await page.setViewportSize(viewport);
    await drawer.waitFor({state:'detached'});
    // Reproduce a delayed Navigation activation after the breakpoint already changed.
    const trigger=shell.locator('.d4-hamburger');
    await trigger.dispatchEvent('click');
    await drawer.waitFor({state:'detached'});
    assert.equal(await trigger.getAttribute('aria-expanded'),'false');
    await button('Briefing',shell.locator('.d4-rail')).press('Enter');
    await main('Briefing');
}
