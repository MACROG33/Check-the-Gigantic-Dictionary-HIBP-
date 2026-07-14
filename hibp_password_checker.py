import hashlib
import threading
import tkinter as tk
from tkinter import messagebox
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


API_URL = "https://api.pwnedpasswords.com/range/{}"
REQUEST_TIMEOUT = 10


def check_password_with_hibp(password: str) -> tuple[int, str]:
    
    password_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()

    
    prefix = password_hash[:5]
    suffix = password_hash[5:]

    request = Request(
        API_URL.format(prefix),
        headers={
            "User-Agent": "HIBP-Password-Checker-Student-Project",
            "Add-Padding": "true",
        },
        method="GET",
    )

    with urlopen(request, timeout=REQUEST_TIMEOUT) as response:
        if response.status != 200:
            raise RuntimeError(f"API ตอบกลับด้วยสถานะ {response.status}")

        response_text = response.read().decode("utf-8")

    for line in response_text.splitlines():
        try:
            returned_suffix, count_text = line.strip().split(":", 1)
            count = int(count_text)
        except (ValueError, TypeError):
            continue

        # รายการ Padding จะมี count = 0 จึงไม่ถือว่าเป็นรหัสผ่านที่พบจริง
        if returned_suffix.upper() == suffix and count > 0:
            return count, prefix

    return 0, prefix


class PasswordCheckerApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("HIBP Password Checker")
        self.root.geometry("620x430")
        self.root.resizable(False, False)
        self.root.configure(bg="#f3f4f6")

        self.password_var = tk.StringVar()
        self.show_password_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="พร้อมตรวจสอบ")
        self.result_var = tk.StringVar(
            value="กรอกรหัสผ่านที่ต้องการตรวจสอบ แล้วกดปุ่ม “ตรวจสอบรหัสผ่าน”"
        )

        self._build_ui()

    def _build_ui(self) -> None:
        header = tk.Frame(self.root, bg="#111827", height=90)
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header,
            text="HIBP Password Checker",
            font=("Tahoma", 20, "bold"),
            fg="white",
            bg="#111827",
        ).pack(pady=(16, 2))

        tk.Label(
            header,
            text="ตรวจสอบรหัสผ่านด้วย K-anonymity",
            font=("Tahoma", 10),
            fg="#d1d5db",
            bg="#111827",
        ).pack()

        content = tk.Frame(self.root, bg="#f3f4f6", padx=35, pady=25)
        content.pack(fill="both", expand=True)

        tk.Label(
            content,
            text="รหัสผ่านที่ต้องการตรวจสอบ",
            font=("Tahoma", 11, "bold"),
            fg="#111827",
            bg="#f3f4f6",
        ).pack(anchor="w")

        entry_frame = tk.Frame(content, bg="#f3f4f6")
        entry_frame.pack(fill="x", pady=(8, 6))

        self.password_entry = tk.Entry(
            entry_frame,
            textvariable=self.password_var,
            show="●",
            font=("Tahoma", 13),
            relief="solid",
            bd=1,
        )
        self.password_entry.pack(side="left", fill="x", expand=True, ipady=8)
        self.password_entry.bind("<Return>", lambda _event: self.start_check())

        tk.Checkbutton(
            content,
            text="แสดงรหัสผ่าน",
            variable=self.show_password_var,
            command=self.toggle_password_visibility,
            font=("Tahoma", 9),
            bg="#f3f4f6",
            activebackground="#f3f4f6",
        ).pack(anchor="w")

        button_frame = tk.Frame(content, bg="#f3f4f6")
        button_frame.pack(fill="x", pady=(15, 15))

        self.check_button = tk.Button(
            button_frame,
            text="ตรวจสอบรหัสผ่าน",
            command=self.start_check,
            font=("Tahoma", 11, "bold"),
            fg="white",
            bg="#2563eb",
            activebackground="#1d4ed8",
            activeforeground="white",
            relief="flat",
            cursor="hand2",
            padx=18,
            pady=9,
        )
        self.check_button.pack(side="left")

        tk.Button(
            button_frame,
            text="ล้างข้อมูล",
            command=self.clear_form,
            font=("Tahoma", 10),
            fg="#111827",
            bg="#e5e7eb",
            activebackground="#d1d5db",
            relief="flat",
            cursor="hand2",
            padx=18,
            pady=9,
        ).pack(side="left", padx=(10, 0))

        self.result_box = tk.Label(
            content,
            textvariable=self.result_var,
            font=("Tahoma", 11),
            fg="#1f2937",
            bg="white",
            justify="left",
            anchor="w",
            wraplength=510,
            relief="solid",
            bd=1,
            padx=18,
            pady=18,
        )
        self.result_box.pack(fill="x")

        tk.Label(
            content,
            textvariable=self.status_var,
            font=("Tahoma", 9),
            fg="#6b7280",
            bg="#f3f4f6",
        ).pack(anchor="w", pady=(10, 0))

        tk.Label(
            content,
            text="โปรแกรมส่งเฉพาะ 5 ตัวแรกของ SHA-1 Hash ไปยัง HIBP ไม่ได้ส่งรหัสผ่านจริง",
            font=("Tahoma", 8),
            fg="#6b7280",
            bg="#f3f4f6",
        ).pack(anchor="w", pady=(12, 0))

        self.password_entry.focus_set()

    def toggle_password_visibility(self) -> None:
        self.password_entry.configure(
            show="" if self.show_password_var.get() else "●"
        )

    def start_check(self) -> None:
        password = self.password_var.get()

        if not password:
            messagebox.showwarning("ข้อมูลไม่ครบ", "กรุณากรอกรหัสผ่านก่อนตรวจสอบ")
            self.password_entry.focus_set()
            return

        self.check_button.configure(state="disabled", text="กำลังตรวจสอบ...")
        self.status_var.set("กำลังเชื่อมต่อกับ HIBP API")
        self.result_var.set("โปรดรอสักครู่ กำลังตรวจสอบข้อมูล...")
        self.result_box.configure(fg="#1f2937")

        # ใช้ Thread เพื่อไม่ให้หน้าต่าง GUI ค้างระหว่างรอ API
        threading.Thread(
            target=self._check_in_background,
            args=(password,),
            daemon=True,
        ).start()

    def _check_in_background(self, password: str) -> None:
        try:
            count, prefix = check_password_with_hibp(password)
            self.root.after(0, self._show_result, count, prefix)

        except HTTPError as error:
            self.root.after(
                0,
                self._show_error,
                f"HIBP API ตอบกลับด้วย HTTP {error.code}",
            )
        except URLError:
            self.root.after(
                0,
                self._show_error,
                "ไม่สามารถเชื่อมต่ออินเทอร์เน็ตหรือ HIBP API ได้",
            )
        except TimeoutError:
            self.root.after(
                0,
                self._show_error,
                "หมดเวลาการเชื่อมต่อ กรุณาลองใหม่อีกครั้ง",
            )
        except Exception as error:
            self.root.after(
                0,
                self._show_error,
                f"เกิดข้อผิดพลาด: {error}",
            )

    def _show_result(self, count: int, prefix: str) -> None:
        if count > 0:
            self.result_var.set(
                "⚠ พบรหัสผ่านนี้ในฐานข้อมูล HIBP\n\n"
                f"พบทั้งหมด {count:,} ครั้ง\n"
                "ไม่ควรใช้รหัสผ่านนี้กับบัญชีใด ๆ และควรเปลี่ยนทันที"
            )
            self.result_box.configure(fg="#b91c1c")
            self.status_var.set(
                f"ตรวจสอบสำเร็จ — Prefix ที่ส่งไปยัง API: {prefix}"
            )
        else:
            self.result_var.set(
                "✓ ไม่พบรหัสผ่านนี้ในฐานข้อมูล HIBP\n\n"
                "ผลลัพธ์นี้ไม่ได้ยืนยันว่ารหัสผ่านปลอดภัยทั้งหมด "
                "แต่หมายถึงยังไม่พบในชุดข้อมูลของ HIBP"
            )
            self.result_box.configure(fg="#047857")
            self.status_var.set(
                f"ตรวจสอบสำเร็จ — Prefix ที่ส่งไปยัง API: {prefix}"
            )

        self.check_button.configure(state="normal", text="ตรวจสอบรหัสผ่าน")

    def _show_error(self, message: str) -> None:
        self.result_var.set(f"ไม่สามารถตรวจสอบได้\n\n{message}")
        self.result_box.configure(fg="#b91c1c")
        self.status_var.set("การตรวจสอบล้มเหลว")
        self.check_button.configure(state="normal", text="ตรวจสอบรหัสผ่าน")

    def clear_form(self) -> None:
        self.password_var.set("")
        self.result_var.set(
            "กรอกรหัสผ่านที่ต้องการตรวจสอบ แล้วกดปุ่ม “ตรวจสอบรหัสผ่าน”"
        )
        self.result_box.configure(fg="#1f2937")
        self.status_var.set("พร้อมตรวจสอบ")
        self.show_password_var.set(False)
        self.toggle_password_visibility()
        self.password_entry.focus_set()


def main() -> None:
    root = tk.Tk()
    PasswordCheckerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()