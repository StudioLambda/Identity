// Renders the login pages from Design components into static templates.
//
// The output is committed: `cargo build` reads the files and never runs Node. Run
// `npm ci && npm run render` in `ui/` after changing a page or upgrading Design, and
// commit what changes in `crates/identity/templates/` and `crates/identity/assets/`. CI
// runs the same command and fails when the committed files differ.

import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'

import { components, initialsMark, pages } from './pages.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const crate = resolve(here, '../../crates/identity')
const styles = resolve(
  dirname(fileURLToPath(import.meta.resolve('@studiolambda/design/styles.css'))),
  'styles'
)

/**
 * Reads a stylesheet of the library and inlines every file it imports, each one once.
 */
function inline(file, seen) {
  if (seen.has(file)) {
    return ''
  }

  seen.add(file)

  const source = readFileSync(file, 'utf8')

  return source.replace(/@import\s+'([^']+)';\n?/g, function (_, path) {
    return inline(resolve(dirname(file), path), seen)
  })
}

/**
 * Builds one stylesheet with the tokens, the base and the styles of the named components.
 */
function stylesheet(names) {
  const seen = new Set()
  const parts = names.map(function (name) {
    return inline(resolve(styles, `${name}.css`), seen)
  })

  // Every file opens with the same layer order. One copy at the top is enough.
  const order = '@layer λ.tokens, λ.base, λ.components;\n'

  return order + parts.join('').replaceAll(order, '').replaceAll('@layer λ.components;', '')
}

/**
 * Moves every inline style of the markup into a rule, and returns both.
 *
 * The components set their spacing through `style` attributes. The pages are served with
 * a content security policy that allows our stylesheet and nothing inline, so each
 * distinct style becomes a rule that the element names with `data-style`. The rules are
 * outside every layer, so they win over the component styles as the attribute did.
 */
function extractStyles(markup, rules) {
  return markup.replace(/ style="([^"]*)"/g, function (_, style) {
    if (!rules.includes(style)) {
      rules.push(style)
    }

    return ` data-style="${rules.indexOf(style)}"`
  })
}

const rules = []
const documents = Object.entries(pages).map(function ([name, page]) {
  const markup = renderToStaticMarkup(createElement(page.body))
  const body = extractStyles(markup, rules).replaceAll(initialsMark, '{{ initials }}')

  if (body.includes('<script') || body.includes(' style=')) {
    throw new Error(`${name} renders a script or an inline style`)
  }

  return { name, title: page.title, head: page.head ?? [], body }
})

const extracted = rules.map(function (style, index) {
  return `[data-style="${index}"]{${style}}`
})

const motion = readFileSync(resolve(here, 'motion.css'), 'utf8')
const css = stylesheet(components) + extracted.join('') + '\n' + motion
const script = readFileSync(resolve(here, 'passkey.js'), 'utf8')

/**
 * Returns the address of an asset, with a hash of its content so a browser can keep it.
 */
function address(name, content) {
  const version = createHash('sha256').update(content).digest('hex').slice(0, 12)

  return `/assets/${name}?v=${version}`
}

mkdirSync(resolve(crate, 'assets'), { recursive: true })
mkdirSync(resolve(crate, 'templates'), { recursive: true })
writeFileSync(resolve(crate, 'assets/login.css'), css)
writeFileSync(resolve(crate, 'assets/passkey.js'), script)

for (const { name, title, head, body } of documents) {
  const html = [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="robots" content="noindex">',
    `<title>${title}</title>`,
    `<link rel="stylesheet" href="${address('login.css', css)}">`,
    ...head.map((line) => line.replace('%passkey.js%', address('passkey.js', script))),
    '</head>',
    `<body>${body}</body>`,
    '</html>',
    '',
  ].join('\n')

  writeFileSync(resolve(crate, `templates/${name}.html`), html)

  console.log(`${name}.html ${Buffer.byteLength(html)} bytes`)
}

console.log(`login.css ${Buffer.byteLength(css)} bytes, ${address('login.css', css)}`)
