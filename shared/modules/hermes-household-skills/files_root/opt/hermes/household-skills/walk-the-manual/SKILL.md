---
name: walk-the-manual
description: "Find household guidance in the local manual."
---

# Walk the manual

Search the local household manual before acting on appliance questions.
Use GET /api/v1/docs/search?q=<topic> with a useful topic.
Read a returned page using its `read_url`, or find it under /opt/docs/docs.
Follow relevant returned `doors` to related pages.
Read the page's “For the assistant” box when present.
Use the manual for current procedures and exact details.
If search or a page is unavailable, say so rather than inventing steps.
