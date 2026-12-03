import { defineConfig } from 'vitepress'

const repository = 'https://github.com/jasen215/rsia'
const releases = 'https://github.com/jasen215/rsia/releases'

const searchTranslations = {
  translations: {
    button: {
      buttonText: '搜索',
      buttonAriaLabel: '搜索',
    },
    modal: {
      displayDetails: '显示详细列表',
      resetButtonTitle: '重置搜索',
      backButtonTitle: '关闭搜索',
      noResultsText: '没有找到结果',
      footer: {
        selectText: '选择',
        navigateText: '切换',
        closeText: '关闭',
      },
    },
  },
}

export default defineConfig({
  title: 'rsia',
  description: 'A local-first, protocol-first agent runtime',
  base: '/rsia/',
  cleanUrls: true,
  lastUpdated: true,
  sitemap: { hostname: 'https://jasen215.github.io/rsia/' },
  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/rsia/favicon.svg' }],
  ],
  themeConfig: {
    siteTitle: 'rsia',
    socialLinks: [{ icon: 'github', link: repository }],
    search: {
      provider: 'local',
      options: {
        locales: {
          'zh-CN': searchTranslations,
          zh: searchTranslations,
        },
      },
    },
    editLink: {
      pattern: 'https://github.com/jasen215/rsia/edit/main/docs/site/:path',
      text: 'Edit this page on GitHub',
    },
    footer: {
      message: 'Local-first, protocol-first. <a href="https://github.com/jasen215/rsia">Source on GitHub</a>.',
      copyright: 'Copyright © 2026 Jasen Han',
    },
  },
  locales: {
    root: {
      label: 'English',
      lang: 'en',
      themeConfig: {
        nav: [
          {
            text: 'Getting Started',
            link: '/getting-started/what-is-rsia',
            activeMatch: '/getting-started/',
          },
          {
            text: 'Guide',
            link: '/guide/architecture',
            activeMatch: '/guide/',
          },
          {
            text: 'Reference',
            link: '/reference/cli',
            activeMatch: '/reference/',
          },
          {
            text: 'Project',
            link: '/project/changelog',
            activeMatch: '/project/',
          },
          { text: 'Releases', link: releases },
        ],
        sidebar: {
          '/getting-started/': [
            {
              text: 'Getting Started',
              items: [
                { text: 'What is rsia', link: '/getting-started/what-is-rsia' },
                { text: 'Installation', link: '/getting-started/installation' },
                { text: 'Quick start', link: '/getting-started/quick-start' },
              ],
            },
          ],
          '/guide/': [
            {
              text: 'Guide',
              items: [
                { text: 'Architecture', link: '/guide/architecture' },
                { text: 'Sessions and turns', link: '/guide/sessions-and-turns' },
                { text: 'Security model', link: '/guide/security-model' },
                { text: 'Providers and models', link: '/guide/providers-and-models' },
                { text: 'Tools and MCP', link: '/guide/tools-and-mcp' },
              ],
            },
          ],
          '/reference/': [
            {
              text: 'Reference',
              items: [
                { text: 'CLI', link: '/reference/cli' },
                { text: 'Error codes', link: '/reference/error-codes' },
                { text: 'Doctor checks', link: '/reference/doctor-checks' },
              ],
            },
          ],
          '/project/': [
            {
              text: 'Project',
              items: [
                { text: 'Changelog', link: '/project/changelog' },
                { text: 'Security policy', link: '/project/security' },
                { text: 'Privacy', link: '/project/privacy' },
              ],
            },
          ],
        },
      },
    },
    'zh-CN': {
      label: '简体中文',
      lang: 'zh-CN',
      link: '/zh-CN/',
      themeConfig: {
        nav: [
          {
            text: '快速开始',
            link: '/zh-CN/getting-started/what-is-rsia',
            activeMatch: '/zh-CN/getting-started/',
          },
          {
            text: '指南',
            link: '/zh-CN/guide/architecture',
            activeMatch: '/zh-CN/guide/',
          },
          {
            text: '参考',
            link: '/zh-CN/reference/cli',
            activeMatch: '/zh-CN/reference/',
          },
          {
            text: '项目',
            link: '/zh-CN/project/changelog',
            activeMatch: '/zh-CN/project/',
          },
          { text: '发布版', link: releases },
        ],
        sidebar: {
          '/zh-CN/getting-started/': [
            {
              text: '快速开始',
              items: [
                { text: '什么是 rsia', link: '/zh-CN/getting-started/what-is-rsia' },
                { text: '安装', link: '/zh-CN/getting-started/installation' },
                { text: '快速上手', link: '/zh-CN/getting-started/quick-start' },
              ],
            },
          ],
          '/zh-CN/guide/': [
            {
              text: '指南',
              items: [
                { text: '架构', link: '/zh-CN/guide/architecture' },
                { text: '会话与回合', link: '/zh-CN/guide/sessions-and-turns' },
                { text: '安全模型', link: '/zh-CN/guide/security-model' },
                { text: 'Provider 与模型', link: '/zh-CN/guide/providers-and-models' },
                { text: '工具与 MCP', link: '/zh-CN/guide/tools-and-mcp' },
              ],
            },
          ],
          '/zh-CN/reference/': [
            {
              text: '参考',
              items: [
                { text: 'CLI', link: '/zh-CN/reference/cli' },
                { text: '错误码', link: '/zh-CN/reference/error-codes' },
                { text: 'doctor 检查', link: '/zh-CN/reference/doctor-checks' },
              ],
            },
          ],
          '/zh-CN/project/': [
            {
              text: '项目',
              items: [
                { text: '变更日志', link: '/zh-CN/project/changelog' },
                { text: '安全策略', link: '/zh-CN/project/security' },
                { text: '隐私说明', link: '/zh-CN/project/privacy' },
              ],
            },
          ],
        },
        lastUpdated: { text: '最后更新于' },
        docFooter: { prev: '上一页', next: '下一页' },
        outline: { label: '本页目录' },
        editLink: {
          pattern: 'https://github.com/jasen215/rsia/edit/main/docs/site/:path',
          text: '在 GitHub 上编辑此页',
        },
        footer: {
          message: '本机优先、协议优先。<a href="https://github.com/jasen215/rsia">源码见 GitHub</a>。',
          copyright: 'Copyright © 2026 Jasen Han',
        },
      },
    },
  },
})
