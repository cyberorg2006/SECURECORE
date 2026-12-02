from pathlib import Path

path = Path("app/routes.py")
source = path.read_text(encoding="utf-8")

old = '''@main.route("/admin")
@login_required
def admin_dashboard():
    if not _is_admin_user(current_user):
        abort(404)
    return render_template("admin_dashboard.html")
'''

if not path.with_name("routes.py.backup").exists():
    raise SystemExit("STOP: routes.py.backup not found. Create the backup first.")

if source.count(old) != 1:
    raise SystemExit("STOP: Expected admin route was not found exactly once. No changes made.")

if "def admin_unlock_user(" in source:
    raise SystemExit("STOP: Admin unlock route already exists. No changes made.")

new = '''@main.route("/admin")
@login_required
def admin_dashboard():
    if not _is_admin_user(current_user):
        abort(404)

    now = _utc_now()
    users = db.session.scalars(
        select(User).order_by(User.created_at.desc())
    ).all()

    locked_users = 0
    for user in users:
        user.is_locked = _lockout_is_active(user, now)
        if user.is_locked:
            locked_users += 1

    return render_template(
        "admin_dashboard.html",
        users=users,
        total_users=len(users),
        locked_users=locked_users,
    )


@main.route("/admin/users/<int:user_id>/unlock", methods=["POST"])
@login_required
def admin_unlock_user(user_id):
    if not _is_admin_user(current_user):
        abort(404)

    user = db.session.get(User, user_id)
    if user is None:
        abort(404)

    user.failed_login_attempts = 0
    user.locked_until = None

    try:
        db.session.commit()
        flash(f"Account unlocked successfully for {user.email}.", "success")
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception("Failed to unlock user account")
        flash("Could not unlock the account. Please try again.", "danger")

    return redirect(url_for("main.admin_dashboard"))
'''

backup = path.with_name("routes.py.backup")
backup.write_text(source, encoding="utf-8")
path.write_text(source.replace(old, new, 1), encoding="utf-8")

print("SUCCESS: Admin dashboard route updated.")
print("SUCCESS: Account unlock route added.")
print("Backup:", backup)
print("Updated file:", path)
