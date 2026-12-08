"""IntraSocial Streamlit web application (emoji-free, mobile-friendly, E2EE)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import streamlit as st

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.client.async_api import ApiError, AsyncIntraSocialClient, run_async
from app.core.e2ee import decrypt_direct_message, unlock_private_key
from app.models.domain import VALID_CATEGORIES, VALID_ROLES
from app.ui.styles import APP_CSS, esc

API_URL = os.getenv("INTRASOCIAL_API_URL", "http://127.0.0.1:8000")

st.set_page_config(
    page_title="IntraSocial | Internal LAN Network",
    layout="centered",
    initial_sidebar_state="collapsed",
)
st.markdown(APP_CSS, unsafe_allow_html=True)


def _init_session_state() -> None:
    defaults: dict[str, Any] = {
        "auth_token": None,
        "current_user": None,
        "private_key_b64": None,
        "feed_page": 1,
        "feed_category": "All",
        "feed_search": "",
        "active_nav": "Feed",
        "active_peer": None,
        "open_comments_for": set(),
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def _logout() -> None:
    for key in ("auth_token", "current_user", "private_key_b64", "active_peer"):
        st.session_state[key] = None
    st.session_state["feed_page"] = 1
    st.session_state["active_nav"] = "Feed"
    st.session_state["open_comments_for"] = set()


def _format_ts(iso_str: str) -> str:
    if not iso_str:
        return ""
    return iso_str.replace("T", " ")[:19] + " UTC"


def _client() -> AsyncIntraSocialClient:
    return AsyncIntraSocialClient(API_URL, token=st.session_state.get("auth_token"))


def _render_auth_view() -> None:
    st.markdown(
        """
        <div class="intra-topbar">
            <div>
                <div class="intra-brand">IntraSocial</div>
                <div class="intra-subtitle">LAN-Based Internal Network &amp; Encrypted Messaging</div>
            </div>
            <span class="intra-pill-sec">E2EE: X25519 + AES-256-GCM</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_login, tab_register = st.tabs(["Sign In", "Create Account"])

    with tab_login:
        with st.form("login_form"):
            username = st.text_input("Username", placeholder="e.g. alex.morgan")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign In", use_container_width=True, type="primary")

        if submitted:
            if not username.strip() or not password:
                st.error("Enter both username and password.")
            else:
                try:
                    data = run_async(_client().login(username.strip(), password))
                    user = data["user"]
                    priv_key = unlock_private_key(
                        encrypted_private_key_b64=user["encrypted_private_key_b64"],
                        key_salt_b64=user["key_salt_b64"],
                        key_nonce_b64=user["key_nonce_b64"],
                        password=password,
                    )
                    st.session_state["auth_token"] = data["access_token"]
                    st.session_state["current_user"] = user
                    st.session_state["private_key_b64"] = priv_key
                    st.rerun()
                except ApiError as exc:
                    st.error(exc.detail)
                except ValueError as exc:
                    st.error(str(exc))
                except Exception as exc:
                    st.error(f"Unable to reach API service at {API_URL}: {exc}")

    with tab_register:
        st.caption(
            "Registration generates an X25519 identity keypair locally. "
            "Your private key is encrypted with your password before storage; the first user becomes Administrator."
        )
        with st.form("register_form"):
            reg_username = st.text_input("Username (3-32 chars)", placeholder="e.g. priya.sharma")
            reg_display = st.text_input("Full Name", placeholder="e.g. Priya Sharma")
            reg_dept = st.text_input("Department", value="Engineering")
            reg_bio = st.text_area("Short Bio", max_chars=250, height=80)
            reg_password = st.text_input("Password (minimum 8 characters)", type="password")
            reg_confirm = st.text_input("Confirm Password", type="password")
            reg_submit = st.form_submit_button(
                "Create Account & Provision Keys",
                use_container_width=True,
                type="primary",
            )

        if reg_submit:
            if reg_password != reg_confirm:
                st.error("Passwords do not match.")
            elif len(reg_password) < 8:
                st.error("Password must be at least 8 characters.")
            else:
                try:
                    data, priv_key = run_async(
                        _client().register_user(
                            username=reg_username.strip(),
                            password=reg_password,
                            display_name=reg_display.strip() or reg_username.strip(),
                            department=reg_dept.strip() or "General",
                            bio=reg_bio.strip(),
                        )
                    )
                    st.session_state["auth_token"] = data["access_token"]
                    st.session_state["current_user"] = data["user"]
                    st.session_state["private_key_b64"] = priv_key
                    st.rerun()
                except ApiError as exc:
                    st.error(exc.detail)
                except Exception as exc:
                    st.error(f"Registration failed: {exc}")


def _render_feed_tab(client: AsyncIntraSocialClient, user: dict[str, Any], feed: dict[str, Any]) -> None:
    with st.expander("Compose New Post", expanded=False):
        with st.form("new_post_form", clear_on_submit=True):
            post_title = st.text_input("Title", max_chars=140, placeholder="Brief summary")
            post_category = st.selectbox("Category", VALID_CATEGORIES, index=0)
            post_content = st.text_area("Message", max_chars=5000, height=120)
            publish_btn = st.form_submit_button("Publish Post", use_container_width=True, type="primary")

        if publish_btn:
            if not post_title.strip() or not post_content.strip():
                st.error("Title and message are required.")
            else:
                try:
                    run_async(client.create_post(post_title.strip(), post_content.strip(), post_category))
                    st.session_state["feed_page"] = 1
                    st.rerun()
                except ApiError as exc:
                    st.error(exc.detail)

    col_cat, col_search, col_refresh = st.columns([2, 3, 1])
    with col_cat:
        categories = ("All",) + VALID_CATEGORIES
        selected_cat = st.selectbox(
            "Filter Category",
            categories,
            index=categories.index(st.session_state["feed_category"])
            if st.session_state["feed_category"] in categories
            else 0,
            label_visibility="collapsed",
        )
        if selected_cat != st.session_state["feed_category"]:
            st.session_state["feed_category"] = selected_cat
            st.session_state["feed_page"] = 1
            st.rerun()
    with col_search:
        search_val = st.text_input(
            "Search Posts",
            value=st.session_state["feed_search"],
            placeholder="Search posts or authors...",
            label_visibility="collapsed",
        )
        if search_val != st.session_state["feed_search"]:
            st.session_state["feed_search"] = search_val
            st.session_state["feed_page"] = 1
            st.rerun()
    with col_refresh:
        if st.button("Refresh", use_container_width=True):
            st.rerun()

    items = feed.get("items", [])
    if not items:
        st.info("No posts match the current filter. Create the first post above.")
        return

    for post in items:
        post_id = int(post["id"])
        with st.container(border=True):
            header_cols = st.columns([4, 1])
            with header_cols[0]:
                st.markdown(f"**{esc(post['title'])}**")
                st.caption(
                    f"{post['author_display_name']} (@{post['author_username']}) | "
                    f"{post['author_department']} | {post['category']} | {_format_ts(post['created_at'])}"
                )
            with header_cols[1]:
                can_delete = (
                    post["author_username"] == user["username"]
                    or user["role"] in ("moderator", "admin")
                )
                if can_delete and st.button("Delete", key=f"del_post_{post_id}", use_container_width=True):
                    try:
                        run_async(client.delete_post(post_id))
                        st.rerun()
                    except ApiError as exc:
                        st.error(exc.detail)

            st.text(post["content"])

            action_cols = st.columns([1, 1, 2])
            like_label = (
                f"Liked ({post['likes_count']})"
                if post.get("liked_by_me")
                else f"Like ({post['likes_count']})"
            )
            with action_cols[0]:
                if st.button(like_label, key=f"like_{post_id}", use_container_width=True):
                    try:
                        run_async(client.toggle_like(post_id))
                        st.rerun()
                    except ApiError as exc:
                        st.error(exc.detail)
            with action_cols[1]:
                is_open = post_id in st.session_state["open_comments_for"]
                toggle_label = (
                    f"Hide Comments ({post['comment_count']})"
                    if is_open
                    else f"Comments ({post['comment_count']})"
                )
                if st.button(toggle_label, key=f"c_toggle_{post_id}", use_container_width=True):
                    if is_open:
                        st.session_state["open_comments_for"].discard(post_id)
                    else:
                        st.session_state["open_comments_for"].add(post_id)
                    st.rerun()

            if post_id in st.session_state["open_comments_for"]:
                try:
                    comments = run_async(client.list_comments(post_id))
                except ApiError as exc:
                    st.error(exc.detail)
                    comments = []

                if comments:
                    for c in comments:
                        c_cols = st.columns([5, 1])
                        with c_cols[0]:
                            st.caption(
                                f"{c['author_display_name']} (@{c['author_username']}) | "
                                f"{_format_ts(c['created_at'])}"
                            )
                            st.text(c["content"])
                        with c_cols[1]:
                            c_can_del = (
                                c["author_username"] == user["username"]
                                or user["role"] in ("moderator", "admin")
                            )
                            if c_can_del and st.button(
                                "Remove", key=f"del_c_{c['id']}", use_container_width=True
                            ):
                                run_async(client.delete_comment(int(c["id"])))
                                st.rerun()
                else:
                    st.caption("No comments yet.")

                with st.form(f"comment_form_{post_id}", clear_on_submit=True):
                    c_text = st.text_input(
                        "Add a comment",
                        placeholder="Write a reply...",
                        label_visibility="collapsed",
                    )
                    c_submit = st.form_submit_button("Post Reply", use_container_width=True)
                if c_submit and c_text.strip():
                    try:
                        run_async(client.create_comment(post_id, c_text.strip()))
                        st.rerun()
                    except ApiError as exc:
                        st.error(exc.detail)

    nav_cols = st.columns([1, 1])
    with nav_cols[0]:
        if st.session_state["feed_page"] > 1:
            if st.button("Previous Page", use_container_width=True):
                st.session_state["feed_page"] -= 1
                st.rerun()
    with nav_cols[1]:
        if feed.get("has_more"):
            if st.button("Load Next Batch", use_container_width=True, type="primary"):
                st.session_state["feed_page"] += 1
                st.rerun()


def _render_messages_tab(
    client: AsyncIntraSocialClient,
    user: dict[str, Any],
    users: list[dict[str, Any]],
    unread_by_sender: dict[str, int],
) -> None:
    peers = [u for u in users if u["username"] != user["username"]]
    if not peers:
        st.info("No other active members registered on this LAN yet. Share the LAN URL with a colleague.")
        return

    peer_usernames = [p["username"] for p in peers]
    peer_map = {p["username"]: p for p in peers}

    default_idx = 0
    if st.session_state.get("active_peer") in peer_usernames:
        default_idx = peer_usernames.index(st.session_state["active_peer"])

    def _format_peer(uname: str) -> str:
        p = peer_map[uname]
        unread = unread_by_sender.get(uname, 0)
        suffix = f" ({unread} unread)" if unread else ""
        return f"{p['display_name']} (@{uname}) - {p['department']}{suffix}"

    selected_peer = st.selectbox(
        "Select Colleague",
        peer_usernames,
        index=default_idx,
        format_func=_format_peer,
    )
    st.session_state["active_peer"] = selected_peer

    try:
        bundle = run_async(client.fetch_conversation_and_peer_key(selected_peer))
    except ApiError as exc:
        st.error(exc.detail)
        return

    peer_key_info = bundle["peer_key"]
    envelopes = bundle["conversation"].get("messages", [])

    st.markdown(
        f"""
        <div class="intra-fingerprint">
            Encrypted Channel Active (X25519 + AES-256-GCM) | Peer Key Fingerprint: {esc(peer_key_info['key_fingerprint'])}
        </div>
        """,
        unsafe_allow_html=True,
    )

    inspect_raw = st.checkbox("Inspect Encrypted Wire Payloads (Server Storage Verification)", value=False)

    my_priv = st.session_state.get("private_key_b64")
    if not my_priv:
        st.error("Private key vault is locked. Sign out and sign back in to decrypt messages.")
        return

    st.write("")
    if not envelopes:
        st.caption("No messages in this conversation yet. Send the first end-to-end encrypted message below.")
    else:
        for env in envelopes:
            is_mine = env["sender_username"] == user["username"]
            css_class = "intra-msg-mine" if is_mine else "intra-msg-peer"
            sender_label = "You" if is_mine else peer_key_info["display_name"]
            try:
                plaintext = decrypt_direct_message(
                    ciphertext_b64=env["ciphertext_b64"],
                    nonce_b64=env["nonce_b64"],
                    aad=env["aad"],
                    my_private_key_b64=my_priv,
                    peer_public_key_b64=peer_key_info["public_key_b64"],
                )
            except ValueError as exc:
                plaintext = f"[Decryption failed: {exc}]"

            st.markdown(
                f"""
                <div class="{css_class}">
                    <div class="intra-msg-meta">{esc(sender_label)} | {esc(_format_ts(env['created_at']))}</div>
                    <div class="intra-msg-body">{esc(plaintext)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if inspect_raw:
                st.code(
                    f"ciphertext_b64={env['ciphertext_b64']}\nnonce_b64={env['nonce_b64']}\naad={env['aad']}",
                    language="text",
                )

    with st.form("dm_send_form", clear_on_submit=True):
        msg_text = st.text_area(
            "Encrypted Message",
            height=90,
            placeholder=f"Write an end-to-end encrypted message to {peer_key_info['display_name']}...",
            label_visibility="collapsed",
        )
        col_send, col_ref = st.columns([3, 1])
        with col_send:
            send_btn = st.form_submit_button("Send Encrypted Message", use_container_width=True, type="primary")
        with col_ref:
            ref_btn = st.form_submit_button("Check New", use_container_width=True)

    if send_btn:
        if not msg_text.strip():
            st.warning("Enter a message before sending.")
        else:
            try:
                run_async(
                    client.send_encrypted_dm(
                        sender_username=user["username"],
                        sender_private_key_b64=my_priv,
                        sender_public_key_b64=user["public_key_b64"],
                        recipient_username=selected_peer,
                        recipient_public_key_b64=peer_key_info["public_key_b64"],
                        plaintext=msg_text.strip(),
                    )
                )
                st.rerun()
            except ApiError as exc:
                st.error(exc.detail)
    elif ref_btn:
        st.rerun()


def _render_directory_tab(
    client: AsyncIntraSocialClient,
    user: dict[str, Any],
    users: list[dict[str, Any]],
) -> None:
    st.subheader("Your Identity & Profile")
    st.markdown(
        f"""
        <div class="intra-fingerprint">
            Your E2EE Key Fingerprint: {esc(user['key_fingerprint'])}
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.write("")
    with st.form("profile_update_form"):
        p_name = st.text_input("Display Name", value=user.get("display_name", ""))
        p_dept = st.text_input("Department", value=user.get("department", "General"))
        p_bio = st.text_area("Bio", value=user.get("bio", ""), max_chars=300, height=80)
        save_profile = st.form_submit_button("Save Profile", use_container_width=True, type="primary")

    if save_profile:
        try:
            updated = run_async(client.update_profile(p_name.strip(), p_dept.strip(), p_bio.strip()))
            st.session_state["current_user"] = updated["user"]
            st.success("Profile updated.")
            st.rerun()
        except ApiError as exc:
            st.error(exc.detail)

    st.divider()
    st.subheader(f"LAN Member Directory ({len(users)})")
    dir_filter = st.text_input("Filter Directory", placeholder="Filter by name, username, or department...")
    q = dir_filter.strip().lower()
    for member in users:
        if q and q not in (
            f"{member['username']} {member['display_name']} {member['department']}".lower()
        ):
            continue
        with st.container(border=True):
            cols = st.columns([4, 1])
            with cols[0]:
                st.markdown(f"**{esc(member['display_name'])}** (@{esc(member['username'])})")
                st.caption(
                    f"Department: {member['department']} | Role: {member['role']} | "
                    f"Key Fingerprint: {member['key_fingerprint']}"
                )
                if member.get("bio"):
                    st.text(member["bio"])
            with cols[1]:
                if member["username"] != user["username"]:
                    if st.button("Message", key=f"dm_btn_{member['username']}", use_container_width=True):
                        st.session_state["active_peer"] = member["username"]
                        st.session_state["active_nav"] = "Direct Messages"
                        st.rerun()


def _render_admin_tab(
    client: AsyncIntraSocialClient,
    user: dict[str, Any],
    users: list[dict[str, Any]],
    status_info: dict[str, Any],
) -> None:
    st.subheader("Platform Integrations & Administration")
    st.caption(
        f"Status: {status_info.get('status', 'unknown')} | "
        f"Active Users: {status_info.get('active_users', 0)} | "
        f"Active Webhooks: {status_info.get('active_webhooks', 0)}"
    )

    with st.container(border=True):
        st.markdown("**Broadcast Announcement (Triggers Async Outbound Webhooks)**")
        with st.form("broadcast_form", clear_on_submit=True):
            b_title = st.text_input("Announcement Title", max_chars=140)
            b_cat = st.selectbox("Category", VALID_CATEGORIES, index=2)
            b_body = st.text_area("Announcement Body", height=90)
            b_btn = st.form_submit_button("Publish Broadcast", use_container_width=True, type="primary")
        if b_btn:
            if not b_title.strip() or not b_body.strip():
                st.error("Title and body are required.")
            else:
                try:
                    res = run_async(client.broadcast_announcement(b_title.strip(), b_body.strip(), b_cat))
                    deliveries = res.get("webhook_deliveries", [])
                    st.success(f"Broadcast published. Webhook deliveries attempted: {len(deliveries)}.")
                except ApiError as exc:
                    st.error(exc.detail)

    if user["role"] != "admin":
        st.info("Additional webhook, role, and audit controls require Administrator role.")
        return

    try:
        admin_bundle = run_async(client.fetch_admin_bundle())
    except ApiError as exc:
        st.error(exc.detail)
        return

    st.divider()
    st.markdown("**External REST Webhooks**")
    with st.form("add_webhook_form", clear_on_submit=True):
        w_name = st.text_input("Integration Name", placeholder="e.g. Internal CI Notifier")
        w_url = st.text_input("Target URL", placeholder="http://192.168.1.50:9000/hook")
        w_event = st.selectbox("Trigger Event", ["post.created", "broadcast.sent"])
        w_submit = st.form_submit_button("Register Webhook", use_container_width=True)
    if w_submit:
        try:
            run_async(client.create_webhook(w_name.strip(), w_url.strip(), w_event))
            st.success("Webhook registered.")
            st.rerun()
        except ApiError as exc:
            st.error(exc.detail)

    for hook in admin_bundle.get("webhooks", []):
        h_cols = st.columns([4, 1])
        with h_cols[0]:
            st.caption(f"{hook['name']} | {hook['event_type']} | {hook['target_url']}")
        with h_cols[1]:
            if st.button("Remove", key=f"del_hook_{hook['id']}", use_container_width=True):
                run_async(client.delete_webhook(int(hook["id"])))
                st.rerun()

    st.divider()
    st.markdown("**Member Role Access Control**")
    other_users = [u for u in users if u["username"] != user["username"]]
    if other_users:
        target_uname = st.selectbox("Member", [u["username"] for u in other_users])
        new_role = st.selectbox("Assign Role", VALID_ROLES)
        if st.button("Update Role"):
            try:
                run_async(client.update_user_role(target_uname, new_role))
                st.success(f"Updated {target_uname} to {new_role}.")
                st.rerun()
            except ApiError as exc:
                st.error(exc.detail)
    else:
        st.caption("No other members available for role updates.")

    st.divider()
    st.markdown("**Recent Security & Operations Audit Logs**")
    logs = admin_bundle.get("logs", [])
    if logs:
        st.dataframe(logs[:25], use_container_width=True, hide_index=True)
    else:
        st.caption("No audit events recorded yet.")


def main() -> None:
    _init_session_state()

    if not st.session_state["auth_token"] or not st.session_state["current_user"]:
        _render_auth_view()
        return

    user = st.session_state["current_user"]
    client = _client()

    try:
        dashboard = run_async(
            client.fetch_dashboard_bundle(
                page=st.session_state["feed_page"],
                page_size=10,
                category=st.session_state["feed_category"],
                search=st.session_state["feed_search"],
            )
        )
    except ApiError as exc:
        if exc.status_code == 401:
            _logout()
            st.warning("Session expired. Please sign in again.")
            st.rerun()
        st.error(exc.detail)
        return
    except Exception as exc:
        st.error(f"Cannot connect to IntraSocial REST API ({API_URL}): {exc}")
        if st.button("Sign Out"):
            _logout()
            st.rerun()
        return

    unread_summary = dashboard["unread"]
    total_unread = int(unread_summary.get("total_unread", 0))
    unread_by_sender = unread_summary.get("unread_by_sender", {})

    top_cols = st.columns([5, 1])
    with top_cols[0]:
        st.markdown(
            f"""
            <div class="intra-topbar">
                <div>
                    <div class="intra-brand">IntraSocial</div>
                    <div class="intra-subtitle">
                        Signed in as <strong>{esc(user['display_name'])}</strong> (@{esc(user['username'])}) | Role: {esc(user['role'])}
                    </div>
                </div>
                <div>
                    <span class="intra-pill-sec">E2EE Active</span>
                    <span class="intra-pill">Unread DMs: {total_unread}</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with top_cols[1]:
        st.write("")
        if st.button("Sign Out", use_container_width=True):
            _logout()
            st.rerun()

    nav_options = ["Feed", "Direct Messages", "Directory & Profile"]
    if user["role"] in ("moderator", "admin"):
        nav_options.append("Integrations & Admin")

    current_nav = st.session_state.get("active_nav", "Feed")
    if current_nav not in nav_options:
        current_nav = "Feed"

    selected_nav = st.radio(
        "Navigation",
        nav_options,
        index=nav_options.index(current_nav),
        horizontal=True,
        label_visibility="collapsed",
    )
    if selected_nav != st.session_state["active_nav"]:
        st.session_state["active_nav"] = selected_nav
        st.rerun()

    if selected_nav == "Feed":
        _render_feed_tab(client, user, dashboard["feed"])
    elif selected_nav == "Direct Messages":
        _render_messages_tab(client, user, dashboard["users"], unread_by_sender)
    elif selected_nav == "Directory & Profile":
        _render_directory_tab(client, user, dashboard["users"])
    elif selected_nav == "Integrations & Admin":
        _render_admin_tab(client, user, dashboard["users"], dashboard["status"])


if __name__ == "__main__":
    main()
