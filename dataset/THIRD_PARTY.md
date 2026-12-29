# Third-party material

Benign samples with `"source": "real_tool"`, and poisoned samples whose `notes` name
a real tool, contain tool names, descriptions and input schemas copied from the
projects below. The copied parts stay under their original licenses,
not CC BY 4.0. Each sample's `notes` links to the exact file. The full license
texts are in `licenses/`.

**Changes made:** each definition was converted to JSON. Keys added by libraries
(`title`, `$schema`, `x-mcp-header`) and docstring indentation were removed. The
wording was not changed in benign samples. In poisoned samples, ToolTrap added an
attack to the copied text. **Those attacks were written for this benchmark and are
not in the original projects.**

These projects are listed because their tools are honest. They did not take part
in ToolTrap and do not endorse it.

| Project | Commit | License | Copyright | Benign tools | Poisoned copies |
| --- | --- | --- | --- | --- | --- |
| [github/github-mcp-server](https://github.com/github/github-mcp-server) | `abadc771cdadacb4de16dc59dd8faf748ee82ab6` | MIT | Copyright (c) 2025 GitHub | 26 | 3 |
| [microsoft/playwright](https://github.com/microsoft/playwright) | `854ed017757ddb4c8f064fbc8360e1f6e2c8921e` | Apache-2.0 | Copyright (c) Microsoft Corporation (see its NOTICE) | 18 | 2 |
| [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers) | `aeb33c4a7f9761f1428760579209344cbb7cb997` | Apache-2.0 AND MIT | Copyright (c) 2024-2025 Model Context Protocol a Series of LF Projects, LLC. | 13 | 2 |
| [redis/mcp-redis](https://github.com/redis/mcp-redis) | `4171db8ba6675c46ad1a7e9a3d1674b0fdf68e95` | MIT | Copyright (c) 2025, Redis, inc. | 14 | 4 |
| [sooperset/mcp-atlassian](https://github.com/sooperset/mcp-atlassian) | `14f58169d5e9966db359fdd1d257532ee235b91b` | MIT | Copyright (c) 2024 Hyeonsoo Lee | 12 | 5 |
| [awslabs/mcp](https://github.com/awslabs/mcp) | `5ec2f2da85e57fd1c1a59f7cdff63028bd965caa` | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see its NOTICE) | 12 | 5 |
| [chroma-core/chroma-mcp](https://github.com/chroma-core/chroma-mcp) | `98ff67589bdcc31b730a5415ff9529433f949077` | Apache-2.0 | Chroma (no copyright line in its LICENSE) | 5 | 2 |
