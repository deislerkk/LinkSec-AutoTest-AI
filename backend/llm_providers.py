# -*- coding: utf-8 -*-
"""
LinkSec·AutoTest AI — LLM Provider 抽象层（v3.9.0）
支持多种大模型供应商，供 ai_analyst 统一调用：

  · anthropic           Anthropic Claude（原生 SDK，支持工具调用）
  · openai_compatible   OpenAI 兼容协议（GLM / DeepSeek / Kimi / OpenAI / 自定义 base_url，支持工具调用）
  · mock                内置模拟模式（无 API Key 时自动使用）

配置优先级：/api/settings 的 llm_* 键 > 环境变量（LLM_PROVIDER / LLM_MODEL /
LLM_API_KEY / LLM_BASE_URL）> 旧版 ANTHROPIC_API_KEY 兼容 > mock。
"""
import json
import os
import urllib.error
import urllib.request

# provider 别名 → 实际实现 + 预设 base_url
PROVIDER_ALIASES = {
    'glm':       ('openai_compatible', 'https://open.bigmodel.cn/api/paas/v4'),
    'zai':       ('openai_compatible', 'https://api.z.ai/api/paas/v4'),
    'deepseek':  ('openai_compatible', 'https://api.deepseek.com/v1'),
    'kimi':      ('openai_compatible', 'https://api.moonshot.cn/v1'),
    'moonshot':  ('openai_compatible', 'https://api.moonshot.cn/v1'),
    'openai':    ('openai_compatible', 'https://api.openai.com/v1'),
    'qwen':      ('openai_compatible', 'https://dashscope.aliyuncs.com/compatible-mode/v1'),
    'anthropic': ('anthropic', ''),
    'claude':    ('anthropic', ''),
    'mock':      ('mock', ''),
}

DEFAULT_MODELS = {
    'anthropic': 'claude-sonnet-4-20250514',
    'openai_compatible': 'glm-4.6',
    'mock': 'mock',
}


def resolve_config(settings):
    """合并 settings 与环境变量，返回规范化的 provider 配置。"""
    s = settings or {}

    def pick(key, env):
        return s.get(key) or os.environ.get(env, '')

    provider = pick('llm_provider', 'LLM_PROVIDER')
    model = pick('llm_model', 'LLM_MODEL')
    api_key = pick('llm_api_key', 'LLM_API_KEY')
    base_url = pick('llm_base_url', 'LLM_BASE_URL')

    # 旧版兼容：仅配置 ANTHROPIC_API_KEY 时视为 anthropic
    if not provider and not api_key and os.environ.get('ANTHROPIC_API_KEY'):
        provider, api_key = 'anthropic', os.environ.get('ANTHROPIC_API_KEY')
    if not provider:
        provider = 'mock'

    impl, preset_base = PROVIDER_ALIASES.get(provider.lower(), (provider, ''))
    if impl == 'openai_compatible' and not base_url and preset_base:
        base_url = preset_base
    if not model:
        model = DEFAULT_MODELS.get(impl, 'glm-4.6')

    # v3.12（KB-03）：推理模型思考开关。
    #   disabled（默认）：DeepSeek 系请求携带 thinking:{"type":"disabled"}，避免思考 token 挤占输出预算
    #   enabled：保留思考过程，输出预算下限提升至 4096（reasoning_content 不入正文）
    thinking = (os.environ.get('LLM_THINKING') or 'disabled').strip().lower()
    thinking_param = impl == 'openai_compatible' and provider.lower() in ('deepseek', 'zai')

    return {'provider': impl, 'model': model, 'api_key': api_key,
            'base_url': base_url.rstrip('/') if base_url else '',
            'thinking': thinking, 'thinking_param': thinking_param}


def _to_oa_tools(tools):
    """anthropic tools schema → OpenAI 兼容 tools schema。"""
    return [{'type': 'function',
             'function': {'name': t['name'], 'description': t.get('description', ''),
                          'parameters': t.get('input_schema', {'type': 'object', 'properties': {}})}}
            for t in tools]


class LLMProvider:
    """统一 LLM 调用接口：chat（无工具）与 chat_tools（工具循环原语）。"""

    def __init__(self, cfg):
        self.cfg = cfg
        self._anthropic_client = None
        if cfg['provider'] == 'anthropic':
            import anthropic
            self._anthropic_client = anthropic.Anthropic(api_key=cfg['api_key'])

    # ── 对外统一接口 ─────────────────────────────────────────────────────────
    def chat(self, system, prompt, max_tokens=1024):
        """单轮对话。返回 (text, usage) 或抛出异常。"""
        if self.cfg['provider'] == 'anthropic':
            return self._chat_anthropic(system, prompt, max_tokens)
        text, _, _, usage = self._chat_oa(
            system, [{'role': 'user', 'content': prompt}], None, max_tokens)
        return text, usage

    def chat_tools(self, system, messages, tools, max_tokens=1024):
        """带工具调用的一轮对话。返回 (text, tool_blocks, stop_reason, usage)。
        tool_blocks: [{type:'tool_use', name, input, id}, ...]（归一化格式）"""
        if self.cfg['provider'] == 'anthropic':
            return self._chat_tools_anthropic(system, messages, tools, max_tokens)
        return self._chat_oa(system, messages, _to_oa_tools(tools), max_tokens)

    # ── 消息格式助手（屏蔽供应商差异）───────────────────────────────────────
    def assistant_msg(self, text, tool_blocks):
        """构造 assistant 消息（需原样回传给同一供应商）。"""
        if self.cfg['provider'] == 'anthropic':
            content = []
            if text:
                content.append({'type': 'text', 'text': text})
            for b in tool_blocks:
                content.append({'type': 'tool_use', 'name': b['name'],
                                'input': b['input'], 'id': b['id']})
            return {'role': 'assistant', 'content': content}
        msg = {'role': 'assistant', 'content': text or None}
        if tool_blocks:
            msg['tool_calls'] = [{'id': b['id'], 'type': 'function',
                                  'function': {'name': b['name'],
                                               'arguments': json.dumps(b['input'], ensure_ascii=False)}}
                                 for b in tool_blocks]
        return msg

    def tool_result_msg(self, tool_id, content):
        if self.cfg['provider'] == 'anthropic':
            return {'role': 'user',
                    'content': [{'type': 'tool_result', 'tool_use_id': tool_id, 'content': content}]}
        return {'role': 'tool', 'tool_call_id': tool_id, 'content': content}

    def user_msg(self, text):
        return {'role': 'user', 'content': text}

    # ── Anthropic 实现 ───────────────────────────────────────────────────────
    def _chat_anthropic(self, system, prompt, max_tokens):
        msg = self._anthropic_client.messages.create(
            model=self.cfg['model'], max_tokens=max_tokens, system=system,
            messages=[{'role': 'user', 'content': prompt}])
        u = msg.usage
        return (msg.content[0].text,
                {'prompt_tokens': u.input_tokens, 'completion_tokens': u.output_tokens,
                 'total_tokens': u.input_tokens + u.output_tokens, 'estimated': False})

    def _chat_tools_anthropic(self, system, messages, tools, max_tokens):
        msg = self._anthropic_client.messages.create(
            model=self.cfg['model'], max_tokens=max_tokens, system=system,
            messages=messages, tools=tools)
        u = msg.usage
        text = ''.join(b.text for b in msg.content if b.type == 'text')
        blocks = [{'type': 'tool_use', 'name': b.name, 'input': (b.input or {}), 'id': b.id}
                  for b in msg.content if b.type == 'tool_use']
        usage = {'prompt_tokens': u.input_tokens, 'completion_tokens': u.output_tokens,
                 'total_tokens': u.input_tokens + u.output_tokens, 'estimated': False}
        return text, blocks, str(msg.stop_reason), usage

    # ── OpenAI 兼容实现（GLM / DeepSeek / Kimi / OpenAI …）───────────────────
    def _chat_oa(self, system, messages, tools, max_tokens):
        # v3.12（KB-03）：推理模型思考预算
        thinking = self.cfg.get('thinking', 'disabled')
        if thinking == 'enabled':
            max_tokens = max(max_tokens, 4096)   # 思考 + 正文共享预算时提高下限
        payload = {'model': self.cfg['model'], 'messages': messages,
                   'max_tokens': max_tokens, 'stream': False}
        if self.cfg.get('thinking_param') and thinking == 'disabled':
            payload['thinking'] = {'type': 'disabled'}   # DeepSeek 官方参数，关闭深度思考
        if system:
            payload['messages'] = [{'role': 'system', 'content': system}] + payload['messages']
        if tools:
            payload['tools'] = tools
            payload['tool_choice'] = 'auto'
        url = f"{self.cfg['base_url']}/chat/completions"
        req = urllib.request.Request(
            url, data=json.dumps(payload, ensure_ascii=False).encode('utf-8'),
            headers={'Content-Type': 'application/json',
                     'Authorization': 'Bearer ' + self.cfg['api_key']}, method='POST')
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = json.loads(resp.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            body = e.read(300).decode('utf-8', 'ignore')
            raise RuntimeError(f'LLM HTTP {e.code}: {body}')
        choice = data['choices'][0]
        msg = choice.get('message') or {}
        u = data.get('usage') or {}
        text = (msg.get('content') or '').strip()
        # v3.12（KB-03）：正文为空且存在 reasoning_content 时给出明确诊断，
        # 避免「思考耗尽 max_tokens 预算」静默返回空正文
        if not text and msg.get('reasoning_content'):
            raise RuntimeError(
                '正文为空：模型输出仅含 reasoning_content（思考过程耗尽 max_tokens 预算）。'
                f'请设置环境变量 LLM_THINKING=disabled 关闭深度思考后重试（当前 max_tokens={max_tokens}）')
        blocks = []
        for tc in msg.get('tool_calls') or []:
            try:
                args = json.loads(tc['function'].get('arguments') or '{}')
            except Exception:
                args = {}
            blocks.append({'type': 'tool_use', 'name': tc['function'].get('name', ''),
                           'input': args, 'id': tc.get('id') or 'call_0'})
        stop = choice.get('finish_reason') or 'stop'
        # 归一化：OpenAI 协议 tool_calls ↔ 平台内部 tool_use
        if stop == 'tool_calls':
            stop = 'tool_use'
        usage = {'prompt_tokens': u.get('prompt_tokens', 0),
                 'completion_tokens': u.get('completion_tokens', 0),
                 'total_tokens': u.get('total_tokens', 0) or
                                 u.get('prompt_tokens', 0) + u.get('completion_tokens', 0),
                 'estimated': False}
        return text, blocks, stop, usage
