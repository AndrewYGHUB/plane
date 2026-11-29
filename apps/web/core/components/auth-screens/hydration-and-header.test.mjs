/**
 * Copyright (c) 2023-present Plane Software, Inc. and contributors
 * SPDX-License-Identifier: AGPL-3.0-only
 * See the LICENSE file for details.
 */

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

const ROOT_PATH = new URL("../../../app/root.tsx", import.meta.url);
const HEADER_PATH = new URL("./header.tsx", import.meta.url);

function extractBalancedBlock(source, signaturePattern, label) {
  const match = signaturePattern.exec(source);
  assert.ok(match, `expected to find ${label}`);

  const openBraceIndex = source.indexOf("{", match.index + match[0].length - 1);
  assert.notEqual(openBraceIndex, -1, `expected opening brace for ${label}`);

  let depth = 0;
  for (let i = openBraceIndex; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === "{") depth += 1;
    if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        return source.slice(match.index, i + 1);
      }
    }
  }
  assert.fail(`unterminated block for ${label}`);
}

function compileHydrateFallback(functionSource) {
  const withoutExport = functionSource.replace(/^export\s+/, "");
  const withoutComments = withoutExport.replace(/\/\/[^\n]*/g, "");
  const jsSource = withoutComments
    .replace(/<div\s*\/>/g, '__h("div", null)')
    .replace(/<LogoSpinner\s*\/>/g, "__h(LogoSpinner, null)")
    .replace(/<div\s+className="([^"]+)">\s*([\s\S]*?)\s*<\/div>/g, '__h("div", { className: "$1" }, $2)');

  assert.doesNotMatch(jsSource, /<[A-Za-z]/, "unexpected untransformed JSX in HydrateFallback");
  return jsSource;
}

function createHydrateFallbackHarness(jsSource, { hasWindow, resolvedTheme }) {
  const states = [];
  let stateCursor = 0;
  const effects = [];
  let currentResolvedTheme = resolvedTheme;

  const LogoSpinner = Symbol("LogoSpinner");
  const sandbox = {
    window: hasWindow ? {} : undefined,
    LogoSpinner,
    __h: (type, props, ...children) => ({ type, props: props ? { ...props } : null, children }),
    useTheme: () => ({ resolvedTheme: currentResolvedTheme }),
    useState: (initialValue) => {
      const idx = stateCursor;
      stateCursor += 1;
      if (states.length <= idx) {
        states[idx] = typeof initialValue === "function" ? initialValue() : initialValue;
      }
      const setState = (next) => {
        states[idx] = typeof next === "function" ? next(states[idx]) : next;
      };
      return [states[idx], setState];
    },
    useEffect: (callback, deps) => {
      effects.push({ callback, deps });
    },
  };

  vm.runInNewContext(`${jsSource}\nthis.__HydrateFallback = HydrateFallback;`, sandbox);

  return {
    LogoSpinner,
    render(nextTheme) {
      if (nextTheme !== undefined) {
        currentResolvedTheme = nextTheme;
      }
      stateCursor = 0;
      effects.length = 0;
      return sandbox.__HydrateFallback();
    },
    flushEffects() {
      const pending = effects.splice(0, effects.length);
      for (const effect of pending) {
        effect.callback();
      }
    },
  };
}

test("HydrateFallback keeps initial client hydration identical to SSR prerender across themes", async () => {
  const rootSource = await readFile(ROOT_PATH, "utf8");
  const hydrateFallbackSource = extractBalancedBlock(
    rootSource,
    /export\s+function\s+HydrateFallback\s*\(\s*\)\s*\{/,
    "HydrateFallback"
  );

  // Structural guardrails against returning to synchronous window-branching
  assert.match(rootSource, /import\s+\{[^}]*\buseEffect\b[^}]*\buseState\b[^}]*\}\s+from\s+"react"/);
  assert.doesNotMatch(hydrateFallbackSource, /typeof\s+window/);
  assert.match(rootSource, /<html\s+lang="en"\s+suppressHydrationWarning>/);
  assert.match(rootSource, /<body\s+suppressHydrationWarning>/);

  const compiled = compileHydrateFallback(hydrateFallbackSource);

  // Build-time SSR prerender baseline (window undefined, resolvedTheme undefined)
  const serverHarness = createHydrateFallbackHarness(compiled, {
    hasWindow: false,
    resolvedTheme: undefined,
  });
  const serverTree = serverHarness.render();
  assert.deepEqual(serverTree, { type: "div", props: null, children: [] });

  // Client first synchronous hydration pass with window defined and resolvedTheme already resolved
  for (const theme of ["light", "dark"]) {
    const clientHarness = createHydrateFallbackHarness(compiled, {
      hasWindow: true,
      resolvedTheme: theme,
    });
    const firstClientTree = clientHarness.render();
    assert.deepEqual(
      firstClientTree,
      serverTree,
      `initial client hydration for resolvedTheme="${theme}" must match pre-rendered <div />`
    );

    // After mount effect commits, the themed LogoSpinner container renders
    clientHarness.flushEffects();
    const mountedTree = clientHarness.render();
    assert.deepEqual(mountedTree, {
      type: "div",
      props: { className: "relative flex h-screen w-full items-center justify-center bg-canvas" },
      children: [{ type: clientHarness.LogoSpinner, props: null, children: [] }],
    });
  }

  // Even after mount, unresolved theme continues to return bare <div />
  const unresolvedHarness = createHydrateFallbackHarness(compiled, {
    hasWindow: true,
    resolvedTheme: undefined,
  });
  assert.deepEqual(unresolvedHarness.render(), serverTree);
  unresolvedHarness.flushEffects();
  assert.deepEqual(unresolvedHarness.render(), serverTree);
});

test("AuthHeader maps SIGN_IN and SIGN_UP page titles without inversion while preserving switch links", async () => {
  const headerSource = await readFile(HEADER_PATH, "utf8");
  const mapSource = extractBalancedBlock(headerSource, /const\s+authContentMap\s*=\s*\{/, "authContentMap");

  const EAuthModes = {
    SIGN_IN: "SIGN_IN",
    SIGN_UP: "SIGN_UP",
  };
  const authContentMap = JSON.parse(
    vm.runInNewContext(`JSON.stringify((() => { ${mapSource}; return authContentMap; })())`, { EAuthModes })
  );

  assert.deepEqual(authContentMap[EAuthModes.SIGN_IN], {
    pageTitle: "Sign in",
    text: "auth.common.new_to_plane",
    linkText: "Sign up",
    linkHref: "/sign-up",
  });

  assert.deepEqual(authContentMap[EAuthModes.SIGN_UP], {
    pageTitle: "Sign up",
    text: "auth.common.already_have_an_account",
    linkText: "Sign in",
    linkHref: "/sign-in",
  });

  assert.match(headerSource, /pageTitle=\{t\(authContentMap\[type\]\.pageTitle\)\}/);
  assert.match(headerSource, /<PageHead\s+title=\{pageTitle \+ " - Plane"\}\s*\/>/);
});
