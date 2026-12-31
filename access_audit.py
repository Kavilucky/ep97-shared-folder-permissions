#!/usr/bin/env python3
"""Сверка обезличенного снимка прав. Только локальные данные, без подключения к серверу."""
import argparse
from datetime import datetime
import json
from pathlib import Path


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Укажите дату и время с часовым поясом")
    result = datetime.fromisoformat(value)
    if result.utcoffset() is None:
        raise ValueError("Укажите часовой пояс, например +03:00")
    return result


def path_parts(value):
    if not isinstance(value, str) or any(p in ("", ".", "..") for p in value.split("/")):
        raise ValueError("Нужен относительный путь из дерева")
    if "\\" in value or ":" in value:
        raise ValueError("Используйте условные пути через /")
    return tuple(value.split("/"))


def audit(data):
    now = timestamp(data["checked_at"])
    user = data["user"]
    if not isinstance(user, str) or not user.strip():
        raise ValueError("Укажите условный идентификатор сотрудника")
    for field in ("tree", "allowed_read", "grants"):
        if not isinstance(data[field], list):
            raise ValueError(f"{field} должен быть массивом")
    tree = {path_parts(p) for p in data["tree"]}
    allowed = {path_parts(p) for p in data["allowed_read"]}
    if not tree or not allowed <= tree or any(p[:-1] not in tree for p in tree if len(p) > 1):
        raise ValueError("Проверьте дерево и эталонные пути")
    findings = []
    seen = set()
    for item in data["grants"]:
        if not isinstance(item, dict) or not isinstance(item["user"], str) or not item["user"].strip():
            raise ValueError("Проверьте запись о выдаче права")
        if item["user"] != user:
            continue
        source = path_parts(item["path"])
        if source not in tree or source in seen:
            raise ValueError("Неизвестный или повторный путь выдачи")
        seen.add(source)
        inherited = item["include_children"]
        temporary = item["temporary"]
        if type(inherited) is not bool or type(temporary) is not bool:
            raise ValueError("Для признаков нужны true или false")
        deadline = item["expires_at"]
        if deadline is not None and not temporary:
            raise ValueError("Для разрешения со сроком укажите temporary: true")
        expires = timestamp(deadline) if deadline is not None else None
        issues = []
        if temporary and expires is None:
            issues.append("missing_expiry")
        if expires is not None and now >= expires:
            issues.append("expired")
        # Истёкшая дата не означает, что право уже отозвано.
        for target in sorted(tree):
            if target != source and (not inherited or target[:len(source)] != source):
                continue
            problems = issues + ([] if target in allowed else ["extra_read"])
            if not problems:
                continue
            entry = item.get("log")
            if entry is None:
                author, issued = "Автор и время неизвестны", None
            else:
                author, issued = entry["actor"], entry["issued_at"]
                if not isinstance(author, str) or not author.strip() or timestamp(issued) > now:
                    raise ValueError("Проверьте автора и дату выдачи")
            findings.append({
                "path": "/".join(target), "source": "/".join(source),
                "permission": "direct" if source == target else "inherited",
                "issues": problems, "actor": author, "issued_at": issued,
                "expires_at": deadline,
            })
    return {"checked_at":data["checked_at"], "user":user, "findings":findings}


def main():
    parser = argparse.ArgumentParser(description="Проверить разрешения чтения по снимку JSON")
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    try:
        data = json.loads(args.snapshot.read_text(encoding="utf-8-sig"))
        result = audit(data)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
