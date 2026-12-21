// Verify the built site and the handwritten pages against the content gates.
//
// Runs after `vitepress build`. Every failure names the rule and the file.
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const siteDir = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const repoRoot = resolve(siteDir, '..', '..')
const distDir = join(siteDir, '.vitepress', 'dist')

const generated = new Set([
  'project/security.md',
])

const errors = []

function fail(rule, file, detail) {
  errors.push(`${rule}: ${file}: ${detail}`)
}

function walk(dir, options = {}) {
  const files = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (options.skip?.has(entry.name)) continue
    const absolute = join(dir, entry.name)
    if (entry.isDirectory()) {
      files.push(...walk(absolute, options))
    } else {
      files.push(absolute)
    }
  }
  return files
}

function markdownFiles(dir) {
  return walk(dir, { skip: new Set(['.vitepress', 'node_modules', 'public', 'scripts']) })
    .filter((file) => file.endsWith('.md'))
}

function htmlFiles() {
  if (!existsSync(distDir)) {
    fail('build', 'docs/site/.vitepress/dist', 'missing build output; run docs:build first')
    return []
  }
  return walk(distDir).filter((file) => file.endsWith('.html'))
}

function checkAssets() {
  const releaseYml = join(repoRoot, '.github', 'workflows', 'release.yml')
  if (!existsSync(releaseYml)) {
    fail('assets', '.github/workflows/release.yml', 'missing release workflow')
    return
  }
  const release = readFileSync(releaseYml, 'utf8')
  const expected = new Set(
    [...release.matchAll(/^\s*asset:\s*([a-z0-9-]+)\s*$/gm)].map((match) => match[1]),
  )
  if (expected.size === 0) {
    fail('assets', '.github/workflows/release.yml', 'no matrix asset found')
    return
  }

  const pages = [
    'getting-started/installation.md',
    'zh-CN/getting-started/installation.md',
  ]
  const releasesEntry = 'https://github.com/jasen215/rsia/releases/latest'

  for (const page of pages) {
    const absolute = join(siteDir, page)
    if (!existsSync(absolute)) {
      fail('assets', `docs/site/${page}`, 'missing installation page')
      continue
    }
    const text = readFileSync(absolute, 'utf8')
    if (!text.includes(releasesEntry)) {
      fail('assets', `docs/site/${page}`, `missing Releases entry ${releasesEntry}`)
    }
    const listed = new Set(
      [...text.matchAll(/rsia-<version>-([a-z0-9-]+)\.tar\.gz/g)].map((match) => match[1]),
    )
    for (const asset of expected) {
      if (!listed.has(asset)) {
        fail('assets', `docs/site/${page}`, `missing asset template for ${asset}`)
      }
    }
    for (const asset of listed) {
      if (!expected.has(asset)) {
        fail('assets', `docs/site/${page}`, `asset template for unknown asset ${asset}`)
      }
    }
  }
}

function checkHtml() {
  const files = htmlFiles()
  const privatePatterns = [
    'docs/superpowers',
    'docs/decisions',
    'docs/research',
    'docs/qualification',
    'AGENTS.md',
    'AGENTS_zh.md',
    '/Users/',
  ]
  const specPattern = /spec\s+\d+/
  const approvedAnalyticsId = 'G-YWVWR57BH5'
  const approvedAnalyticsUrl = `https://www.googletagmanager.com/gtag/js?id=${approvedAnalyticsId}`
  const measurementUrlPattern = /https:\/\/www\.googletagmanager\.com\/gtag\/js\?id=([A-Z0-9-]+)/g
  const tagManagerPattern = /GTM-[A-Z0-9]+/g
  const trackerPatterns = [
    'adsbygoogle',
    'google-analytics',
    'plausible.io',
    'umami',
    'clarity.ms',
  ]
  const placeholders = ['<date>', '&lt;date&gt;', 'TODO', 'TBD', 'FIXME', 'Lorem ipsum']
  // Google Search Console ownership files are copied verbatim from public/
  // and cannot carry the site template, so the analytics checks skip them.
  const verificationFilePattern = /^google[a-z0-9]+\.html$/

  for (const file of files) {
    const rel = relative(distDir, file).split(sep).join('/')
    const text = readFileSync(file, 'utf8')

    for (const pattern of privatePatterns) {
      if (text.includes(pattern)) {
        fail('private-link', `dist/${rel}`, `contains ${pattern}`)
      }
    }
    const spec = text.match(specPattern)
    if (spec) {
      fail('private-link', `dist/${rel}`, `contains internal spec reference ${spec[0]}`)
    }
    for (const pattern of trackerPatterns) {
      if (text.includes(pattern)) {
        fail('third-party-script', `dist/${rel}`, `contains ${pattern}`)
      }
    }
    if (!verificationFilePattern.test(rel)) {
      if (!text.includes(approvedAnalyticsUrl)) {
        fail('analytics', `dist/${rel}`, `missing approved analytics loader ${approvedAnalyticsUrl}`)
      }
      const idCount = text.split(approvedAnalyticsId).length - 1
      if (idCount < 2) {
        fail('analytics', `dist/${rel}`, `expected loader and config for ${approvedAnalyticsId}`)
      }
    }
    for (const match of text.matchAll(measurementUrlPattern)) {
      if (match[1] !== approvedAnalyticsId) {
        fail('analytics', `dist/${rel}`, `contains unapproved measurement ID ${match[1]}`)
      }
    }
    for (const match of text.matchAll(tagManagerPattern)) {
      fail('analytics', `dist/${rel}`, `contains tag manager ${match[0]}`)
    }
    for (const pattern of placeholders) {
      if (text.includes(pattern)) {
        fail('placeholder', `dist/${rel}`, `contains ${pattern}`)
      }
    }
  }
  return files.length
}

function checkPairs() {
  const chineseDir = join(siteDir, 'zh-CN')
  const chinesePrefix = chineseDir + sep
  const all = markdownFiles(siteDir)
  const english = all
    .filter((file) => !file.startsWith(chinesePrefix))
    .map((file) => relative(siteDir, file).split(sep).join('/'))

  for (const page of english) {
    if (generated.has(page)) continue
    const chinese = join(chineseDir, page)
    if (!existsSync(chinese)) {
      fail('bilingual-pair', `docs/site/${page}`, `missing zh-CN counterpart`)
    }
  }

  const chinese = all
    .filter((file) => file.startsWith(chinesePrefix))
    .map((file) => relative(chineseDir, file).split(sep).join('/'))

  for (const page of chinese) {
    if (generated.has(page)) continue
    const englishPage = join(siteDir, page)
    if (!existsSync(englishPage)) {
      fail('bilingual-pair', `docs/site/zh-CN/${page}`, 'missing English counterpart')
    }
  }
}

checkAssets()
const htmlCount = checkHtml()
checkPairs()

if (errors.length > 0) {
  for (const error of errors) {
    console.error(`::error::${error}`)
  }
  process.exit(1)
}

console.log(`check-dist: ${htmlCount} HTML file(s) passed all content gates`)
