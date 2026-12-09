import { defineConfig } from 'vitepress'

const repository = 'https://github.com/jasen215/rsia'
const releases = 'https://github.com/jasen215/rsia/releases'
const gaMeasurementId = 'G-YWVWR57BH5'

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
    // Google Analytics 4. The dataLayer has to exist before gtag.js runs, so
    // the inline setup stays ahead of the async loader.
    [
      'script',
      {},
      `
        window.dataLayer = window.dataLayer || [];
        function gtag(){dataLayer.push(arguments);}
        gtag('js', new Date());
        gtag('config', '${gaMeasurementId}');
      `,
    ],
    [
      'script',
      { async: '', src: `https://www.googletagmanager.com/gtag/js?id=${gaMeasurementId}` },
    ],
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
            text: 'Ecosystem',
            items: [
              { text: 'Agents', link: '/ecosystem/agents/general-agent-frameworks' },
              { text: 'Models', link: '/ecosystem/models/closed-frontier-models' },
              { text: 'Self-evolution', link: '/ecosystem/self-evolution/end-to-end-systems' },
              { text: 'Skills', link: '/ecosystem/skills/specifications-and-registries' },
              { text: 'Providers', link: '/ecosystem/providers/international-vendors' },
              { text: 'Research', link: '/ecosystem/research/agents-and-tool-use' },
            ],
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
              ],
            },
          ],
          '/ecosystem/': [
            {
              text: 'Agents',
              collapsed: false,
              items: [
                { text: 'General agent frameworks', link: '/ecosystem/agents/general-agent-frameworks' },
                { text: 'Coding agents', link: '/ecosystem/agents/coding-agents' },
                { text: 'Personal agents', link: '/ecosystem/agents/personal-agents' },
                { text: 'Work agents', link: '/ecosystem/agents/work-agents' },
                { text: 'Local runtimes and self-hosting', link: '/ecosystem/agents/local-runtimes' },
                { text: 'Multi-agent orchestration', link: '/ecosystem/agents/multi-agent-orchestration' },
                { text: 'Protocols and interoperability', link: '/ecosystem/agents/protocols' },
                { text: 'Memory and knowledge layers', link: '/ecosystem/agents/memory-and-knowledge' },
                { text: 'Tools and execution environments', link: '/ecosystem/agents/tools-and-execution' },
                { text: 'Observability and evaluation', link: '/ecosystem/agents/observability-and-evaluation' },
                { text: 'Clients and interfaces', link: '/ecosystem/agents/clients-and-interfaces' },
              ],
            },
            {
              text: 'Models',
              collapsed: false,
              items: [
                { text: 'Closed frontier models', link: '/ecosystem/models/closed-frontier-models' },
                { text: 'Open-weight models', link: '/ecosystem/models/open-weight-models' },
                { text: 'Reasoning models', link: '/ecosystem/models/reasoning-models' },
                { text: 'Embedding models', link: '/ecosystem/models/embedding-models' },
                { text: 'Multimodal models', link: '/ecosystem/models/multimodal-models' },
                { text: 'Local inference runtimes', link: '/ecosystem/models/local-inference-runtimes' },
                { text: 'Model gateways and routing', link: '/ecosystem/models/model-gateways' },
                { text: 'Training and fine-tuning', link: '/ecosystem/models/training-and-fine-tuning' },
                { text: 'Benchmarks and leaderboards', link: '/ecosystem/models/benchmarks' },
              ],
            },
            {
              text: 'Self-evolution',
              collapsed: false,
              items: [
                { text: 'End-to-end self-evolving systems', link: '/ecosystem/self-evolution/end-to-end-systems' },
                { text: 'Prompt and instruction optimization', link: '/ecosystem/self-evolution/prompt-optimization' },
                { text: 'Memory and experience accumulation', link: '/ecosystem/self-evolution/memory-and-experience' },
                { text: 'Tool and skill generation', link: '/ecosystem/self-evolution/tool-generation' },
                { text: 'Code and program evolution', link: '/ecosystem/self-evolution/code-evolution' },
                { text: 'Multi-agent structure evolution', link: '/ecosystem/self-evolution/multi-agent-structure' },
                { text: 'Evaluation and controllability research', link: '/ecosystem/self-evolution/evaluation-and-control' },
              ],
            },
            {
              text: 'Skills',
              collapsed: false,
              items: [
                { text: 'Specifications and registries', link: '/ecosystem/skills/specifications-and-registries' },
                { text: 'Skill discovery and installation tools', link: '/ecosystem/skills/discovery-and-installation' },
                { text: 'Coding and engineering workflows', link: '/ecosystem/skills/coding-workflows' },
                { text: 'Frontend, design, and motion', link: '/ecosystem/skills/frontend-and-design' },
                { text: 'Media and content generation', link: '/ecosystem/skills/media-generation' },
                { text: 'Office and collaboration', link: '/ecosystem/skills/office-and-collaboration' },
                { text: 'Specialized domains', link: '/ecosystem/skills/specialized-domains' },
              ],
            },
            {
              text: 'Providers',
              collapsed: false,
              items: [
                { text: 'International model vendors', link: '/ecosystem/providers/international-vendors' },
                { text: 'Chinese model vendors', link: '/ecosystem/providers/chinese-vendors' },
                { text: 'Aggregators and inference services', link: '/ecosystem/providers/aggregators' },
                { text: 'Cloud platform hosting', link: '/ecosystem/providers/cloud-platforms' },
                { text: 'Local and self-hosted inference', link: '/ecosystem/providers/local-and-self-hosted' },
                { text: 'Access governance and gateways', link: '/ecosystem/providers/access-governance' },
              ],
            },
            {
              text: 'Research',
              collapsed: false,
              items: [
                { text: 'Agents and tool use', link: '/ecosystem/research/agents-and-tool-use' },
                { text: 'Planning and reasoning', link: '/ecosystem/research/planning-and-reasoning' },
                { text: 'Memory and context', link: '/ecosystem/research/memory-and-context' },
                { text: 'Retrieval augmentation and knowledge', link: '/ecosystem/research/retrieval-and-knowledge' },
                { text: 'Multi-agent systems', link: '/ecosystem/research/multi-agent-systems' },
                { text: 'Self-evolution', link: '/ecosystem/research/self-evolution' },
                { text: 'Safety, alignment, and governance', link: '/ecosystem/research/safety-and-governance' },
                { text: 'Protocols and specifications', link: '/ecosystem/research/protocols-and-specifications' },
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
            text: '生态',
            items: [
              { text: 'Agent 生态', link: '/zh-CN/ecosystem/agents/general-agent-frameworks' },
              { text: '模型', link: '/zh-CN/ecosystem/models/closed-frontier-models' },
              { text: '自进化', link: '/zh-CN/ecosystem/self-evolution/end-to-end-systems' },
              { text: '技能', link: '/zh-CN/ecosystem/skills/specifications-and-registries' },
              { text: 'Provider', link: '/zh-CN/ecosystem/providers/international-vendors' },
              { text: '论文', link: '/zh-CN/ecosystem/research/agents-and-tool-use' },
            ],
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
              ],
            },
          ],
          '/zh-CN/ecosystem/': [
            {
              text: 'Agent 生态',
              collapsed: false,
              items: [
                { text: '通用 Agent 框架', link: '/zh-CN/ecosystem/agents/general-agent-frameworks' },
                { text: '编码 Agent', link: '/zh-CN/ecosystem/agents/coding-agents' },
                { text: '个人 Agent', link: '/zh-CN/ecosystem/agents/personal-agents' },
                { text: '工作 Agent', link: '/zh-CN/ecosystem/agents/work-agents' },
                { text: '本地运行与自托管', link: '/zh-CN/ecosystem/agents/local-runtimes' },
                { text: '多 Agent 编排', link: '/zh-CN/ecosystem/agents/multi-agent-orchestration' },
                { text: '协议与互操作', link: '/zh-CN/ecosystem/agents/protocols' },
                { text: '记忆与知识层', link: '/zh-CN/ecosystem/agents/memory-and-knowledge' },
                { text: '工具与执行环境', link: '/zh-CN/ecosystem/agents/tools-and-execution' },
                { text: '可观测与评估', link: '/zh-CN/ecosystem/agents/observability-and-evaluation' },
                { text: '客户端与界面', link: '/zh-CN/ecosystem/agents/clients-and-interfaces' },
              ],
            },
            {
              text: '模型',
              collapsed: false,
              items: [
                { text: '闭源前沿模型', link: '/zh-CN/ecosystem/models/closed-frontier-models' },
                { text: '开源权重模型', link: '/zh-CN/ecosystem/models/open-weight-models' },
                { text: '推理模型', link: '/zh-CN/ecosystem/models/reasoning-models' },
                { text: '嵌入模型', link: '/zh-CN/ecosystem/models/embedding-models' },
                { text: '多模态模型', link: '/zh-CN/ecosystem/models/multimodal-models' },
                { text: '本地推理运行时', link: '/zh-CN/ecosystem/models/local-inference-runtimes' },
                { text: '模型网关与路由', link: '/zh-CN/ecosystem/models/model-gateways' },
                { text: '训练与微调', link: '/zh-CN/ecosystem/models/training-and-fine-tuning' },
                { text: '评测与榜单', link: '/zh-CN/ecosystem/models/benchmarks' },
              ],
            },
            {
              text: '自进化',
              collapsed: false,
              items: [
                { text: '端到端自进化系统', link: '/zh-CN/ecosystem/self-evolution/end-to-end-systems' },
                { text: '提示与指令优化', link: '/zh-CN/ecosystem/self-evolution/prompt-optimization' },
                { text: '记忆与经验积累', link: '/zh-CN/ecosystem/self-evolution/memory-and-experience' },
                { text: '工具与技能自生成', link: '/zh-CN/ecosystem/self-evolution/tool-generation' },
                { text: '代码与程序进化', link: '/zh-CN/ecosystem/self-evolution/code-evolution' },
                { text: '多智能体结构进化', link: '/zh-CN/ecosystem/self-evolution/multi-agent-structure' },
                { text: '评估与可控性研究', link: '/zh-CN/ecosystem/self-evolution/evaluation-and-control' },
              ],
            },
            {
              text: '技能',
              collapsed: false,
              items: [
                { text: '规范与注册中心', link: '/zh-CN/ecosystem/skills/specifications-and-registries' },
                { text: '技能发现与安装工具', link: '/zh-CN/ecosystem/skills/discovery-and-installation' },
                { text: '编码与工程工作流', link: '/zh-CN/ecosystem/skills/coding-workflows' },
                { text: '前端、设计与动效', link: '/zh-CN/ecosystem/skills/frontend-and-design' },
                { text: '媒体与内容生成', link: '/zh-CN/ecosystem/skills/media-generation' },
                { text: '办公与协作', link: '/zh-CN/ecosystem/skills/office-and-collaboration' },
                { text: '专业领域', link: '/zh-CN/ecosystem/skills/specialized-domains' },
              ],
            },
            {
              text: 'Provider',
              collapsed: false,
              items: [
                { text: '国际模型厂商', link: '/zh-CN/ecosystem/providers/international-vendors' },
                { text: '中国模型厂商', link: '/zh-CN/ecosystem/providers/chinese-vendors' },
                { text: '聚合与推理服务', link: '/zh-CN/ecosystem/providers/aggregators' },
                { text: '云平台托管', link: '/zh-CN/ecosystem/providers/cloud-platforms' },
                { text: '本地与自托管推理', link: '/zh-CN/ecosystem/providers/local-and-self-hosted' },
                { text: '接入治理与网关', link: '/zh-CN/ecosystem/providers/access-governance' },
              ],
            },
            {
              text: '论文',
              collapsed: false,
              items: [
                { text: 'Agent 与工具使用', link: '/zh-CN/ecosystem/research/agents-and-tool-use' },
                { text: '规划与推理', link: '/zh-CN/ecosystem/research/planning-and-reasoning' },
                { text: '记忆与上下文', link: '/zh-CN/ecosystem/research/memory-and-context' },
                { text: '检索增强与知识', link: '/zh-CN/ecosystem/research/retrieval-and-knowledge' },
                { text: '多智能体', link: '/zh-CN/ecosystem/research/multi-agent-systems' },
                { text: '自进化', link: '/zh-CN/ecosystem/research/self-evolution' },
                { text: '安全、对齐与治理', link: '/zh-CN/ecosystem/research/safety-and-governance' },
                { text: '协议与规范', link: '/zh-CN/ecosystem/research/protocols-and-specifications' },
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
