"""Interactive, mobile-friendly, emoji-free Streamlit frontend for IntraSocial."""

from __future__ import annotations

import html
from datetime import datetime
from typing import Any

import httpx
import streamlit as st

from app.async_client import IntraSocialAsyncClient, run_async
from app.config import get_lan_ip, settings
from app.security import (
    decrypt_message_e2ee,
    encrypt_message_e2ee,
    public_key_fingerprint,
    unlock_private_key,
)
from ui.styles import APP_CSS


st.set_page_config(
    page_title="IntraSocial | Internal Network",
    layout="wide",
    initial_sidebar_state="collapsed",
)
st.markdown(APP_CSS, unsafe_allow_html=True)


client = IntraSocialAsyncClient()


def _format_ts(iso_ts: str) -> str:
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        return dt.astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return iso_ts


def _extract_error(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        try:
            detail = exc.response.json().get("detail")
            if detail:
                return str(detail)
        except Exception:
            pass
        return f"Request failed ({exc.response.status_code})."
    return str(exc)


def _init_session() -> None:
    defaults: dict[str, Any] = {
        "auth_token": None,
        "current_user": None,
        "private_key_b64": None,
        "public_key_b64": None,
        "feed_items": [],
        "feed_next_cursor": None,
        "feed_pages_loaded": 1,
        "feed_filter_tag": "",
        "feed_search": "",
        "active_nav": "Feed",
        "selected_peer_id": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def _clear_session() -> None:
    for key in (
        "auth_token",
        "current_user",
        "private_key_b64",
        "public_key_b64",
        "feed_items",
        "feed_next_cursor",
        "selected_peer_id",
    ):
        st.session_state[key] = [] if key == "feed_items" else None


def _store_auth_session(auth_payload: dict[str, Any], raw_password: str) -> None:
    bundle = auth_payload["key_bundle"]
    unlocked_priv = unlock_private_key(
        raw_password,
        bundle["encrypted_private_key_b64"],
        bundle["key_nonce_b64"],
        bundle["key_salt_b64"],
    )
    st.session_state["auth_token"] = auth_payload["access_token"]
    st.session_state["current_user"] = auth_payload["user"]
    st.session_state["private_key_b64"] = unlocked_priv
    st.session_state["public_key_b64"] = bundle["public_key_b64"]
    st.session_state["feed_items"] = []
    st.session_state["feed_next_cursor"] = None
    st.session_state["feed_pages_loaded"] = 1


def _render_header(health: dict[str, Any] | None = None, unread_count: int = 0) -> None:
    user = st.session_state.get("current_user")
    lan_ip = (health or {}).get("lan_ip") or get_lan_ip()
    if user:
        right_badge = (
            f'<span class="isoc-pill isoc-pill-secure">E2EE Unlocked</span> '
            f'<span class="isoc-pill">Unread: {unread_count}</span> '
            f'<span class="isoc-pill">LAN: {html.escape(str(lan_ip))}:{settings.ui_port}</span>'
        )
        sub = (
            f"Signed in as {html.escape(user['display_name'])} "
            f"(@{html.escape(user['username'])}, {html.escape(user['department'])})"
        )
    else:
        right_badge = f'<span class="isoc-pill">LAN: {html.escape(str(lan_ip))}:{settings.ui_port}</span>'
        sub = "Private LAN Social Network with End-to-End Encrypted Messaging"

    st.markdown(
        f"""
        <div class="isoc-header">
            <div>
                <p class="isoc-brand">IntraSocial</p>
                <p class="isoc-subtitle">{sub}</p>
            </div>
            <div>{right_badge}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_auth_view() -> None:
    _render_header()
    tab_login, tab_register = st.tabs(["Sign In", "Create Account"])

    with tab_login:
        with st.form("login_form", clear_on_submit=False):
            username = st.text_input("Username", placeholder="admin")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            submitted = st.form_submit_button("Sign In", type="primary", use_container_width=True)
            if submitted:
                try:
                    payload = run_async(client.login(username.strip(), password))
                    _store_auth_session(payload, password)
                    st.rerun()
                except Exception as exc:
                    st.error(_extract_error(exc))
        st.caption(
            "Default initial administrator credentials for first-time setup: "
            "username `admin` / password `Admin@1234`. Change password or create your own account after login."
        )

    with tab_register:
        with st.form("register_form", clear_on_submit=False):
            reg_user = st.text_input("Username", placeholder="alex.chen")
            reg_name = st.text_input("Full Name", placeholder="Alex Chen")
            reg_dept = st.text_input("Department", value="Engineering")
            reg_bio = st.text_area("Short Bio (optional)", max_chars=300)
            reg_pass = st.text_input(
                "Password (minimum 8 characters)", type="password", placeholder="At least 8 characters"
            )
            reg_submit = st.form_submit_button(
                "Register & Generate E2EE Keys", type="primary", use_container_width=True
            )
            if reg_submit:
                try:
                    payload = run_async(
                        client.register(
                            username=reg_user.strip(),
                            display_name=reg_name.strip(),
                            password=reg_pass,
                            department=reg_dept.strip(),
                            bio=reg_bio.strip(),
                        )
                    )
                    _store_auth_session(payload, reg_pass)
                    st.rerun()
                except Exception as exc:
                    st.error(_extract_error(exc))


def _render_feed_view(token: str, current_user: dict[str, Any], initial_feed: dict[str, Any]) -> None:
    if st.session_state.get("feed_pages_loaded", 1) <= 1:
        st.session_state["feed_items"] = initial_feed.get("items", [])
        st.session_state["feed_next_cursor"] = initial_feed.get("next_cursor")

    with st.expander("Compose New Post", expanded=False):
        with st.form("new_post_form", clear_on_submit=True):
            title = st.text_input("Title", max_chars=140, placeholder="Concise update headline")
            content = st.text_area("Content", max_chars=4000, placeholder="Share an update with your team")
            col_a, col_b = st.columns(2)
            with col_a:
                tags_raw = st.text_input("Tags (comma-separated)", placeholder="engineering, release")
            with col_b:
                visibility = st.selectbox("Visibility", ["all", "department"])
            post_btn = st.form_submit_button("Publish Post", type="primary", use_container_width=True)
            if post_btn:
                tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
                try:
                    created = run_async(
                        client.create_post(
                            token,
                            title=title,
                            content=content,
                            tags=tags,
                            visibility=visibility,
                        )
                    )
                    st.session_state["feed_items"] = [created, *st.session_state["feed_items"]]
                    st.success("Post published.")
                    st.rerun()
                except Exception as exc:
                    st.error(_extract_error(exc))

    fcol1, fcol2, fcol3 = st.columns([2, 1, 1])
    with fcol1:
        search_val = st.text_input(
            "Search posts",
            value=st.session_state["feed_search"],
            placeholder="Keyword or username",
            label_visibility="collapsed",
        )
    with fcol2:
        tag_val = st.text_input(
            "Filter tag",
            value=st.session_state["feed_filter_tag"],
            placeholder="Filter by tag",
            label_visibility="collapsed",
        )
    with fcol3:
        if st.button("Apply Filter", use_container_width=True):
            st.session_state["feed_search"] = search_val.strip()
            st.session_state["feed_filter_tag"] = tag_val.strip()
            st.session_state["feed_pages_loaded"] = 1
            st.rerun()

    items = st.session_state["feed_items"]
    if not items:
        st.info("No posts match the current filter.")
        return

    for idx, post in enumerate(items):
        tags_html = "".join(
            f'<span class="isoc-tag">#{html.escape(t)}</span>' for t in post.get("tags", [])
        )
        vis_label = "Department Only" if post.get("visibility") == "department" else "All Staff"
        source_label = post.get("source", "web")
        st.markdown(
            f"""
            <div class="isoc-card">
                <div class="isoc-card-title">{html.escape(post['title'])}</div>
                <div class="isoc-meta">
                    {html.escape(post['author_display_name'])} (@{html.escape(post['author_username'])})
                    &middot; {html.escape(post['author_department'])}
                    &middot; {_format_ts(post['created_at'])}
                    &middot; {html.escape(vis_label)}
                    &middot; Source: {html.escape(source_label)}
                </div>
                <div class="isoc-body">{html.escape(post['content'])}</div>
                <div>{tags_html}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        act1, act2, act3 = st.columns([1, 2, 1])
        with act1:
            like_label = (
                f"Unlike ({post['likes_count']})"
                if post.get("liked_by_me")
                else f"Like ({post['likes_count']})"
            )
            if st.button(like_label, key=f"like_{post['id']}_{idx}", use_container_width=True):
                res = run_async(client.toggle_like(token, post["id"]))
                post["likes_count"] = res["likes_count"]
                post["liked_by_me"] = res["liked_by_me"]
                st.rerun()
        with act2:
            with st.expander(f"Comments ({post['comments_count']})"):
                try:
                    comments = run_async(client.fetch_comments(token, post["id"]))
                    if not comments:
                        st.caption("No comments yet.")
                    for c in comments:
                        st.markdown(
                            f"**{c['author_display_name']}** (`@{c['author_username']}`) "
                            f"- {_format_ts(c['created_at'])}\n\n{c['content']}"
                        )
                        st.divider()
                except Exception as exc:
                    st.error(_extract_error(exc))

                with st.form(f"comment_form_{post['id']}_{idx}", clear_on_submit=True):
                    c_text = st.text_input("Add a comment", max_chars=1000, label_visibility="collapsed")
                    c_btn = st.form_submit_button("Post Comment", use_container_width=True)
                    if c_btn and c_text.strip():
                        try:
                            run_async(client.add_comment(token, post["id"], c_text.strip()))
                            post["comments_count"] += 1
                            st.rerun()
                        except Exception as exc:
                            st.error(_extract_error(exc))
        with act3:
            can_delete = (
                post["author_id"] == current_user["id"] or current_user["role"] == "admin"
            )
            if can_delete and st.button(
                "Delete", key=f"del_{post['id']}_{idx}", use_container_width=True
            ):
                try:
                    run_async(client.delete_post(token, post["id"]))
                    st.session_state["feed_items"] = [
                        p for p in st.session_state["feed_items"] if p["id"] != post["id"]
                    ]
                    st.rerun()
                except Exception as exc:
                    st.error(_extract_error(exc))

    next_cursor = st.session_state.get("feed_next_cursor")
    if next_cursor is not None:
        if st.button("Load Older Posts", use_container_width=True):
            try:
                more = run_async(
                    client.fetch_posts_page(
                        token,
                        limit=settings.default_page_size,
                        cursor=next_cursor,
                        tag=st.session_state["feed_filter_tag"] or None,
                        search=st.session_state["feed_search"] or None,
                    )
                )
                st.session_state["feed_items"].extend(more.get("items", []))
                st.session_state["feed_next_cursor"] = more.get("next_cursor")
                st.session_state["feed_pages_loaded"] = st.session_state.get("feed_pages_loaded", 1) + 1
                st.rerun()
            except Exception as exc:
                st.error(_extract_error(exc))


def _render_messages_view(
    token: str,
    current_user: dict[str, Any],
    users: list[dict[str, Any]],
    unread_summary: dict[str, Any],
) -> None:
    peers = [u for u in users if u["id"] != current_user["id"] and u["is_active"]]
    if not peers:
        st.info("No other active teammates registered yet. Register a second user to test E2EE chat.")
        return

    unread_by_sender = unread_summary.get("by_sender", {})
    peer_labels = {
        p["id"]: (
            f"{p['display_name']} (@{p['username']}, {p['department']})"
            + (f" [{unread_by_sender[str(p['id'])]} unread]" if str(p["id"]) in unread_by_sender else "")
        )
        for p in peers
    }

    default_peer = st.session_state.get("selected_peer_id")
    peer_ids = list(peer_labels.keys())
    default_idx = peer_ids.index(default_peer) if default_peer in peer_ids else 0

    selected_id = st.selectbox(
        "Select Colleague",
        options=peer_ids,
        index=default_idx,
        format_func=lambda pid: peer_labels[pid],
    )
    st.session_state["selected_peer_id"] = selected_id

    try:
        messages, peer_profile = run_async(
            client.fetch_conversation_and_peer(token, selected_id)
        )
    except Exception as exc:
        st.error(_extract_error(exc))
        return

    my_fp = public_key_fingerprint(st.session_state["public_key_b64"])
    peer_fp = peer_profile.get("fingerprint") or public_key_fingerprint(peer_profile["public_key_b64"])
    st.markdown(
        f"""
        <div class="isoc-card">
            <div class="isoc-card-title">End-to-End Encrypted Channel: {html.escape(peer_profile['display_name'])}</div>
            <div class="isoc-meta">Cipher: X25519 ECDH + HKDF-SHA256 + AES-256-GCM</div>
            <div>Your Key Fingerprint: <span class="isoc-fp">{html.escape(my_fp)}</span></div>
            <div style="margin-top:0.35rem;">Peer Key Fingerprint: <span class="isoc-fp">{html.escape(peer_fp)}</span></div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    my_priv_b64 = st.session_state.get("private_key_b64")
    if not my_priv_b64:
        st.error("Private key is locked in this session. Sign out and sign back in to unlock messaging.")
        return

    if not messages:
        st.caption("No encrypted messages exchanged yet. Send the first message below.")
    else:
        for msg in messages:
            is_mine = msg["sender_id"] == current_user["id"]
            peer_pub = (
                msg["recipient_public_key_b64"] if is_mine else msg["sender_public_key_b64"]
            )
            try:
                plaintext = decrypt_message_e2ee(
                    msg["ciphertext_b64"],
                    msg["nonce_b64"],
                    my_priv_b64,
                    peer_pub,
                )
            except ValueError:
                plaintext = "[Unable to decrypt message with current session key]"

            css_cls = "isoc-msg isoc-msg-mine" if is_mine else "isoc-msg isoc-msg-peer"
            sender_label = "You" if is_mine else msg["sender_username"]
            st.markdown(
                f"""
                <div class="{css_cls}">
                    <div class="isoc-msg-meta">{html.escape(sender_label)} &middot; {_format_ts(msg['created_at'])}</div>
                    <div class="isoc-body">{html.escape(plaintext)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with st.form("send_e2ee_msg_form", clear_on_submit=True):
        body = st.text_area("Encrypted Message", max_chars=2000, placeholder="Write a confidential message")
        col_send, col_refresh = st.columns([3, 1])
        with col_send:
            send_btn = st.form_submit_button("Encrypt & Send", type="primary", use_container_width=True)
        with col_refresh:
            refresh_btn = st.form_submit_button("Refresh", use_container_width=True)

        if send_btn and body.strip():
            try:
                ciphertext_b64, nonce_b64 = encrypt_message_e2ee(
                    body.strip(),
                    my_priv_b64,
                    peer_profile["public_key_b64"],
                )
                run_async(
                    client.send_encrypted_message(
                        token,
                        recipient_id=peer_profile["id"],
                        ciphertext_b64=ciphertext_b64,
                        nonce_b64=nonce_b64,
                        sender_public_key_b64=st.session_state["public_key_b64"],
                    )
                )
                st.rerun()
            except Exception as exc:
                st.error(_extract_error(exc))
        elif refresh_btn:
            st.rerun()


def _render_directory_view(
    token: str, current_user: dict[str, Any], users: list[dict[str, Any]]
) -> None:
    st.subheader("My Profile")
    with st.form("profile_update_form"):
        d_name = st.text_input("Display Name", value=current_user["display_name"])
        dept = st.text_input("Department", value=current_user["department"])
        bio = st.text_area("Bio", value=current_user.get("bio", ""), max_chars=300)
        save_btn = st.form_submit_button("Save Profile", type="primary", use_container_width=True)
        if save_btn:
            try:
                updated = run_async(
                    client.update_profile(
                        token,
                        display_name=d_name.strip(),
                        department=dept.strip(),
                        bio=bio.strip(),
                    )
                )
                st.session_state["current_user"] = updated
                st.success("Profile updated.")
                st.rerun()
            except Exception as exc:
                st.error(_extract_error(exc))

    st.subheader("Team Directory")
    for member in users:
        status_txt = "Active" if member["is_active"] else "Inactive"
        fp = member.get("fingerprint") or public_key_fingerprint(member["public_key_b64"])
        st.markdown(
            f"""
            <div class="isoc-card">
                <div class="isoc-card-title">{html.escape(member['display_name'])} (@{html.escape(member['username'])})</div>
                <div class="isoc-meta">
                    Role: {html.escape(member['role'].upper())} &middot;
                    Department: {html.escape(member['department'])} &middot;
                    Status: {status_txt}
                </div>
                <div class="isoc-body">{html.escape(member.get('bio') or 'No bio provided.')}</div>
                <div style="margin-top:0.45rem;">E2EE Fingerprint: <span class="isoc-fp">{html.escape(fp)}</span></div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _render_admin_integrations_view(
    token: str, current_user: dict[str, Any], users: list[dict[str, Any]]
) -> None:
    st.subheader("External LAN Integrations & Webhook Ingestion")
    st.caption(
        "External LAN services (CI/CD, monitoring alerts, internal bots) can publish announcements "
        "to `POST /api/v1/integrations/webhooks/ingest` with an `X-API-Key` header."
    )

    with st.expander("Test External Webhook Ingestion"):
        with st.form("webhook_test_form", clear_on_submit=True):
            api_key_val = st.text_input("Integration API Key (X-API-Key)", type="password")
            w_source = st.text_input("Source System Name", value="ci-runner")
            w_title = st.text_input("Announcement Title", placeholder="Build #412 Deployed")
            w_content = st.text_area("Announcement Body")
            w_tags = st.text_input("Tags (comma-separated)", value="integration, ops")
            w_submit = st.form_submit_button("Send Webhook Post", type="primary", use_container_width=True)
            if w_submit:
                try:
                    created = run_async(
                        client.ingest_external_webhook(
                            api_key_val.strip(),
                            title=w_title,
                            content=w_content,
                            tags=[t.strip() for t in w_tags.split(",") if t.strip()],
                            source=w_source.strip(),
                        )
                    )
                    st.session_state["feed_items"] = [created, *st.session_state["feed_items"]]
                    st.success("External webhook post published to the feed.")
                except Exception as exc:
                    st.error(_extract_error(exc))

    if current_user["role"] != "admin":
        st.info("Administrator privileges are required to issue integration keys, manage roles, or view audit logs.")
        return

    try:
        admin_data = run_async(client.fetch_admin_overview(token))
    except Exception as exc:
        st.error(_extract_error(exc))
        return

    st.subheader("Issue Integration API Key")
    with st.form("create_api_key_form", clear_on_submit=True):
        label = st.text_input("Key Label", placeholder="Jenkins LAN Bot")
        gen_btn = st.form_submit_button("Generate API Key", type="primary", use_container_width=True)
        if gen_btn and label.strip():
            try:
                created_key = run_async(client.create_integration_key(token, label.strip()))
                st.warning("Copy this API key now. It will not be shown again in plaintext.")
                st.code(created_key["api_key"], language="text")
            except Exception as exc:
                st.error(_extract_error(exc))

    if admin_data["keys"]:
        st.markdown("**Issued Integration Keys**")
        for item in admin_data["keys"]:
            state = "Active" if item["is_active"] else "Revoked"
            st.markdown(
                f"- **{item['label']}** (`{state}`) — created by `{item['created_by']}` at {_format_ts(item['created_at'])}"
            )

    st.subheader("Access Control Management")
    for member in users:
        if member["id"] == current_user["id"]:
            continue
        col1, col2, col3 = st.columns([2, 1, 1])
        with col1:
            st.write(f"{member['display_name']} (@{member['username']})")
        with col2:
            new_role = st.selectbox(
                "Role",
                options=["member", "admin"],
                index=0 if member["role"] == "member" else 1,
                key=f"role_{member['id']}",
                label_visibility="collapsed",
            )
        with col3:
            active_flag = st.checkbox(
                "Active",
                value=bool(member["is_active"]),
                key=f"active_{member['id']}",
            )
        if st.button("Apply Role Change", key=f"save_role_{member['id']}", use_container_width=True):
            try:
                run_async(
                    client.update_user_role(
                        token,
                        user_id=member["id"],
                        role=new_role,
                        is_active=active_flag,
                    )
                )
                st.success(f"Updated permissions for @{member['username']}.")
                st.rerun()
            except Exception as exc:
                st.error(_extract_error(exc))

    st.subheader("Security Audit Log")
    for entry in admin_data["audit_logs"]:
        st.caption(
            f"[{_format_ts(entry['created_at'])}] {entry['actor_username']} -> {entry['action']} ({entry['detail']})"
        )


def main() -> None:
    _init_session()
    token = st.session_state.get("auth_token")

    if not token:
        _render_auth_view()
        return

    try:
        bundle = run_async(
            client.fetch_dashboard_bundle(
                token,
                limit=settings.default_page_size,
                tag=st.session_state["feed_filter_tag"] or None,
                search=st.session_state["feed_search"] or None,
            )
        )
    except Exception as exc:
        st.error(f"Session expired or API unreachable: {_extract_error(exc)}")
        if st.button("Return to Sign In"):
            _clear_session()
            st.rerun()
        return

    st.session_state["current_user"] = bundle["me"]
    current_user = bundle["me"]
    unread_total = bundle["unread"].get("total_unread", 0)
    _render_header(bundle["health"], unread_total)

    nav_col, logout_col = st.columns([5, 1])
    with nav_col:
        nav = st.radio(
            "Navigation",
            options=["Feed", "Messages", "Directory", "Integrations"],
            horizontal=True,
            label_visibility="collapsed",
            key="active_nav",
        )
    with logout_col:
        if st.button("Sign Out", use_container_width=True):
            _clear_session()
            st.rerun()

    if nav == "Feed":
        _render_feed_view(token, current_user, bundle["feed"])
    elif nav == "Messages":
        _render_messages_view(token, current_user, bundle["users"], bundle["unread"])
    elif nav == "Directory":
        _render_directory_view(token, current_user, bundle["users"])
    elif nav == "Integrations":
        _render_admin_integrations_view(token, current_user, bundle["users"])


if __name__ == "__main__":
    main()
