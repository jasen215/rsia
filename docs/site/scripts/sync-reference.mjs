// Generate the site's reference pages from repository sources.
//
// The script is deterministic: no network, no timestamps, and it only writes a
// file when the generated content differs. Run it from `docs:dev`/`docs:build`.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const siteDir = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const repoRoot = resolve(siteDir, '..', '..')
const repository = 'https://github.com/jasen215/rsia'

const sources = [
  {
    source: 'SECURITY.md',
    english: 'project/security.md',
    chinese: 'zh-CN/project/security.md',
    title: { en: 'Security policy', zh: '安全策略' },
    description: {
      en: 'How to report a vulnerability and how the rsia security model works.',
      zh: '漏洞报告流程与 rsia 安全模型。',
    },
  },
]

function fail(message) {
  console.error(message)
  process.exit(1)
}

function stripTitle(markdown) {
  return markdown.replace(/^#\s+.*(?:\r?\n)+/, '')
}

function page({ title, description, note, body }) {
  const yaml = [
    '---',
    `title: ${JSON.stringify(title)}`,
    `description: ${JSON.stringify(description)}`,
    'lastUpdated: false',
    'editLink: false',
    '---',
    '',
    `# ${title}`,
    '',
    note,
    '',
    body.trim(),
    '',
  ].join('\n')
  return yaml
}

function writeIfChanged(path, content) {
  const absolute = join(siteDir, path)
  mkdirSync(dirname(absolute), { recursive: true })
  if (existsSync(absolute) && readFileSync(absolute, 'utf8') === content) {
    return false
  }
  writeFileSync(absolute, content)
  return true
}

let written = 0

for (const entry of sources) {
  const sourcePath = join(repoRoot, entry.source)
  if (!existsSync(sourcePath)) {
    fail(`sync-reference: missing source file: ${entry.source}`)
  }

  const body = stripTitle(readFileSync(sourcePath, 'utf8'))
  const url = `${repository}/blob/main/${entry.source}`
  const sourceLink = `[\`${entry.source}\`](${url})`

  const english = page({
    title: entry.title.en,
    description: entry.description.en,
    note: `> This page is generated from ${sourceLink} on every build. Edit the source file, not this page.`,
    body,
  })
  const chinese = page({
    title: entry.title.zh,
    description: entry.description.zh,
    note: `> 本页在每次构建时由${sourceLink}生成。请修改源文件，不要编辑本页。`,
    body,
  })

  if (writeIfChanged(entry.english, english)) written += 1
  if (writeIfChanged(entry.chinese, chinese)) written += 1
}

console.log(`sync-reference: ${written} generated page(s) updated`)
