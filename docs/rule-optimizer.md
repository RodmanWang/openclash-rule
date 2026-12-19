# OpenClash Rule Optimizer

以 `main` 分支 `rule-provider/` 为输入。每个 YAML provider 文件都是完全独立的整理单元：分类、去重和校验均只在当前文件内执行。

## 严格文件边界

- **禁止跨文件迁移**：不从一个 provider 文件向另一个文件移动、复制、合并或拆分任何规则。
- 厂商/服务分类（例如 `# > Google`）只调整当前文件内部的规则位置。
- 去重集合按文件重置；相同规则若分别存在于两个不同文件，不会因本工具而被跨文件删除。
- 不更改规则参数、策略组、分流目标或文件归属。

## 本地运行

    python -m pip install PyYAML
    python scripts/optimize_rules.py --root rule-provider --report reports/rule-optimization.md

## 保守整理策略

只去除同一文件内完全重复的规则；按明确域名后缀/精确关键词归类；保留分类内原有顺序。不自动合并 CIDR、不删除父子域名。未知归属保留在原分类或 Other。每个文件单独进行 YAML 解析和 payload 数量校验。
