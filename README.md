# CANNJudge 单账号 CLI

在终端下载算子工程模板、预检源码、提交评测和查询结果。`cann.py` 是独立的 Python 脚本，Python 3.10 或更新版本即可运行。命令结果为 JSON。

## 登录

在浏览器登录 [CANNJudge](https://cannjudge.cn/home)。在开发者工具的「应用 → Cookie」中找到 `cannjudge_auth`，复制它的值，然后在自己的终端中运行以下命令并粘贴到隐藏输入框。

```text
python cann.py auth import
python cann.py auth status
```

CLI 会向平台验证会话，只保存一个登录状态。自动识别失败时，可在 `auth import` 后加 `--user-id` 和自己的数字账号 ID。请通过隐藏输入框导入 Cookie。Windows 使用 DPAPI 加密，文件位于 `%LOCALAPPDATA%\cannjudge-cli`。Linux 和 macOS 使用权限为 `600` 的文件，位于 `${XDG_CONFIG_HOME:-~/.config}/cannjudge-cli`。运行 `python cann.py auth logout` 可清除脚本的本机会话，浏览器仍可继续使用。

## 下载、预检和提交

把命令中的 `题目链接或ID` 替换成当前 CANNJudge 题目详情页的 HTTPS 链接，或题目的 24 位 ID。

```text
python cann.py template "题目链接或ID" --out ./work/project
```

修改工程里平台标为可编辑的文件。`--dry-run` 会列出拟提交的文件、字节数、请求摘要和额度。已有工程也可以直接加 `--problem "题目链接或ID"` 做预检。

```text
python cann.py submit ./work/project --dry-run
python cann.py submit ./work/project --request-id run-001
python cann.py result "提交ID" --wait 60
```

正式提交返回 `submission_id`，可以稍后查询。`result` 提供平台返回的状态、可见测试点精度和耗时。`ranking "题目链接或ID"` 返回单题榜单与平台公开的逐点耗时和 TBest，隐藏值用 `null` 表示。题目权限、报名、评测状态和实际额度以平台为准。 [CANNJudge 开发者指南](https://gitcode.com/fuyangchenghu/cann-judge/blob/master/docs/场景化指南/CANNJudge开发者指南.md)

## 额度和回执

```text
python cann.py usage --problem "题目链接或ID"
python cann.py history --limit 20
python cann.py receipt run-001
```

- 本机提交间隔为 182 秒。CLI 根据官方历史检查当天额度，按北京时间零点换日。题目对应赛事公布了独立额度时，按该赛事计数。未提供目标题目时显示默认的本机账号合计预检，每日上限 50 次。
- 同一个请求 ID 和同一份源码复用成功回执。省略 `--request-id` 时，脚本用请求摘要作为 ID。
- 连接中断或平台未返回提交 ID 时，脚本会保留未确认的本地回执。先用 `history` 核对官方是否收到，再决定是否提交新请求。

## 测试

```text
python -m unittest discover -s tests -v
```

离线测试使用合成模板、会话和提交记录。项目采用 MIT 许可证。
