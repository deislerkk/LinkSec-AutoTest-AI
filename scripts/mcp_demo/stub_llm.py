#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""stub_llm.py — OpenAI 兼容桩 LLM（纯标准库，仅供 scripts/mcp_demo 演示使用）。

行为脚本（按历史 tool 消息数分轮）：
  第 0 个工具结果 → 要求调用 mcp__locked-server__read_file（演示 enabled=false 门控）
  第 1 个工具结果 → 要求调用 mcp__fs__read_file（真实执行 filesystem MCP）
  第 2 个工具结果 → 结束并输出最终分析（引用工具返回内容作为证据）

用法：python3 stub_llm.py <证据文件绝对路径> [端口]
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

EVIDENCE_PATH = sys.argv[1] if len(sys.argv) > 1 else '/tmp/probe.txt'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 15999


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        print('[stub-llm]', *a)

    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        body = json.loads(self.rfile.read(n) or b'{}')
        messages = body.get('messages') or []
        tool_results = [m for m in messages if m.get('role') == 'tool']

        def reply(content=None, tool_calls=None, finish='stop'):
            payload = {
                'id': 'stub-1', 'object': 'chat.completion',
                'model': body.get('model', 'stub'),
                'choices': [{'index': 0, 'finish_reason': finish,
                             'message': {'role': 'assistant', 'content': content or ''}}],
                'usage': {'prompt_tokens': 10, 'completion_tokens': 10, 'total_tokens': 20},
            }
            if tool_calls:
                payload['choices'][0]['message']['tool_calls'] = tool_calls
            data = json.dumps(payload).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        if len(tool_results) == 0:
            reply(tool_calls=[{
                'id': 'call_gate', 'type': 'function',
                'function': {'name': 'mcp__locked-server__read_file',
                             'arguments': json.dumps({'path': EVIDENCE_PATH})},
            }], finish='tool_calls')
        elif len(tool_results) == 1:
            reply(tool_calls=[{
                'id': 'call_fs', 'type': 'function',
                'function': {'name': 'mcp__fs__read_file',
                             'arguments': json.dumps({'path': EVIDENCE_PATH})},
            }], finish='tool_calls')
        else:
            last = tool_results[-1].get('content', '')
            reply(content='MCP 端到端验证完成。外部工具调用记录：%d 次'
                          '（含 1 次门控拒绝 + 1 次真实执行）。'
                          'filesystem MCP read_file 返回：%s' % (len(tool_results), last[:80]))


if __name__ == '__main__':
    print('[stub-llm] listening on :%d, evidence=%s' % (PORT, EVIDENCE_PATH))
    HTTPServer(('127.0.0.1', PORT), H).serve_forever()
