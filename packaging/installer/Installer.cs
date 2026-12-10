using System;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("yanas net setup")]
[assembly: AssemblyDescription("yanas net network simulator installer")]
[assembly: AssemblyProduct("yanas net")]
[assembly: AssemblyCompany("yanas")]
[assembly: AssemblyCopyright("Copyright (c) 2026 yanas")]
[assembly: AssemblyVersion("0.1.0.0")]
[assembly: AssemblyFileVersion("0.1.0.0")]
[assembly: AssemblyInformationalVersion("0.1.0.0")]

namespace YanasInstaller
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            string dir = null;
            bool addPath = true;
            for(int i = 0; i < args.Length; ++i)
            {
                if(args[i] == "--silent" && i + 1 < args.Length)
                    dir = args[i + 1];
                if(args[i] == "--no-path")
                    addPath = false;
            }
            if(dir != null)
            {
                InstallerForm.SilentInstall(dir, addPath);
                return;
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new InstallerForm());
        }
    }

    internal sealed class InstallerForm : Form
    {
        private const string AppName = "yanas net";
        private const string Version = "0.1.0 beta";
        private const string UninstallKey =
            "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\yanasnet";

        private readonly Label title;
        private readonly RichTextBox licenseBox;
        private readonly Button agreeButton;
        private readonly Button declineButton;
        private readonly Panel installPanel;
        private readonly TextBox dirBox;
        private readonly Button browseButton;
        private readonly CheckBox pathCheck;
        private readonly CheckBox launchCheck;
        private readonly Button installButton;
        private readonly Button cancelButton;

        public InstallerForm()
        {
            Text = AppName + " " + Version + " Setup";
            ClientSize = new Size(660, 540);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;

            title = new Label();
            title.Text = AppName + " " + Version;
            title.Font = new Font(FontFamily.GenericSansSerif, 16, FontStyle.Bold);
            title.SetBounds(20, 16, 620, 32);
            Controls.Add(title);

            Label notice = new Label();
            notice.Text = "Please review the license and notices before installing. " +
                          "You must accept them to continue.";
            notice.SetBounds(20, 56, 620, 34);
            Controls.Add(notice);

            licenseBox = new RichTextBox();
            licenseBox.SetBounds(20, 96, 620, 330);
            licenseBox.ReadOnly = true;
            licenseBox.BackColor = Color.White;
            licenseBox.BorderStyle = BorderStyle.FixedSingle;
            licenseBox.Text = LicenseText();
            Controls.Add(licenseBox);

            agreeButton = new Button();
            agreeButton.Text = "I accept";
            agreeButton.SetBounds(430, 448, 100, 32);
            agreeButton.Click += delegate { ShowInstallPage(); };
            Controls.Add(agreeButton);

            declineButton = new Button();
            declineButton.Text = "I do not accept";
            declineButton.SetBounds(540, 448, 100, 32);
            declineButton.Click += delegate { Close(); };
            Controls.Add(declineButton);

            installPanel = new Panel();
            installPanel.SetBounds(20, 90, 620, 400);
            installPanel.Visible = false;
            Controls.Add(installPanel);

            Label dirLabel = new Label();
            dirLabel.Text = "Install folder:";
            dirLabel.SetBounds(0, 10, 120, 24);
            installPanel.Controls.Add(dirLabel);

            dirBox = new TextBox();
            dirBox.SetBounds(0, 36, 500, 26);
            dirBox.Text = DefaultInstallDir();
            installPanel.Controls.Add(dirBox);

            browseButton = new Button();
            browseButton.Text = "Browse...";
            browseButton.SetBounds(510, 34, 90, 28);
            browseButton.Click += delegate { BrowseFolder(); };
            installPanel.Controls.Add(browseButton);

            pathCheck = new CheckBox();
            pathCheck.Text = "Add this folder to my user PATH";
            pathCheck.SetBounds(0, 82, 420, 26);
            pathCheck.Checked = true;
            installPanel.Controls.Add(pathCheck);

            launchCheck = new CheckBox();
            launchCheck.Text = "Launch yanas net after installation";
            launchCheck.SetBounds(0, 114, 420, 26);
            launchCheck.Checked = true;
            installPanel.Controls.Add(launchCheck);

            Label note = new Label();
            note.Text = "Installs per-user; no administrator rights are required. " +
                        "An uninstall entry is added to Windows Settings > Apps.";
            note.SetBounds(0, 158, 600, 40);
            installPanel.Controls.Add(note);

            installButton = new Button();
            installButton.Text = "Install";
            installButton.SetBounds(430, 300, 100, 34);
            installButton.Click += delegate { Install(); };
            installPanel.Controls.Add(installButton);

            cancelButton = new Button();
            cancelButton.Text = "Cancel";
            cancelButton.SetBounds(540, 300, 80, 34);
            cancelButton.Click += delegate { Close(); };
            installPanel.Controls.Add(cancelButton);
        }

        private static string LicenseText()
        {
            return
                AppName + " " + Version + "\r\n\r\n" +
                "Copyright (C) yanas net contributors.\r\n" +
                "Licensed under the GNU General Public License version 3 or later.\r\n\r\n" +
                "This is a 0.1.0 beta test release. Features and scene formats may change " +
                "before 1.0. Feedback and bug reports are welcome.\r\n\r\n" +
                "This program is free software: you can redistribute it and/or modify it " +
                "under the terms of the GNU General Public License as published by the Free " +
                "Software Foundation, either version 3 of the License, or (at your option) " +
                "any later version.\r\n\r\n" +
                "This program is distributed in the hope that it will be useful, but WITHOUT " +
                "ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or " +
                "FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for " +
                "more details.\r\n\r\n" +
                "You should have received a copy of the GNU General Public License along " +
                "with this program. If not, see <https://www.gnu.org/licenses/>.\r\n\r\n" +
                "Installation adds a per-user folder, optionally updates your user PATH, " +
                "and registers an uninstall entry. No system-wide services are installed.\r\n";
        }

        private static string DefaultInstallDir()
        {
            string local = Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(Path.Combine(local, "Programs"), "yanas-net");
        }

        private void ShowInstallPage()
        {
            licenseBox.Visible = false;
            agreeButton.Visible = false;
            declineButton.Visible = false;
            title.Text = AppName + " " + Version + " — Install";
            installPanel.Visible = true;
        }

        private void BrowseFolder()
        {
            using(FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = "Choose the yanas net install folder";
                dlg.SelectedPath = dirBox.Text;
                if(dlg.ShowDialog(this) == DialogResult.OK)
                    dirBox.Text = dlg.SelectedPath;
            }
        }

        private void Install()
        {
            string dir = dirBox.Text.Trim();
            if(dir.Length == 0)
            {
                MessageBox.Show(this, "Choose an install folder.", AppName,
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                Directory.CreateDirectory(dir);
                ExtractPayload(dir);
                File.WriteAllText(Path.Combine(dir, "uninstall.ps1"), UninstallScript());
                RegisterUninstall(dir);

                bool changed = false;
                if(pathCheck.Checked)
                    changed = AddToUserPath(dir);
                if(changed)
                    MessageBox.Show(this,
                        "The install folder was added to your user PATH. " +
                        "Open a new terminal to use 'ysn'.",
                        AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);

                MessageBox.Show(this,
                    AppName + " was installed to:\r\n" + dir,
                    AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);

                if(launchCheck.Checked)
                {
                    string exe = Path.Combine(dir, "ysn.exe");
                    if(File.Exists(exe))
                        System.Diagnostics.Process.Start(exe);
                }
                Close();
            }
            catch(Exception ex)
            {
                MessageBox.Show(this,
                    "Installation failed:\r\n" + ex.Message, AppName,
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private static void ExtractPayload(string dir)
        {
            Assembly asm = Assembly.GetExecutingAssembly();
            using(Stream s = asm.GetManifestResourceStream("yanas.payload.zip"))
            {
                if(s == null)
                    throw new InvalidOperationException("installer payload is missing");
                string zip = Path.Combine(Path.GetTempPath(),
                    "yanas-net-" + Guid.NewGuid().ToString("N") + ".zip");
                try
                {
                    using(FileStream fs = File.Create(zip))
                        s.CopyTo(fs);
                    ZipFile.ExtractToDirectory(zip, dir);
                }
                finally
                {
                    if(File.Exists(zip))
                        File.Delete(zip);
                }
            }
        }

        private static bool AddToUserPath(string dir)
        {
            string current = Environment.GetEnvironmentVariable(
                "Path", EnvironmentVariableTarget.User) ?? "";
            string[] parts = current.Split(new char[] { ';' },
                StringSplitOptions.RemoveEmptyEntries);
            foreach(string p in parts)
                if(string.Equals(p.TrimEnd('\\'), dir.TrimEnd('\\'),
                                 StringComparison.OrdinalIgnoreCase))
                    return false;
            string next = current.Length == 0 ? dir : current.TrimEnd(';') + ";" + dir;
            Environment.SetEnvironmentVariable("Path", next,
                EnvironmentVariableTarget.User);
            return true;
        }

        private static void RegisterUninstall(string dir)
        {
            using(RegistryKey key = Registry.CurrentUser.CreateSubKey(UninstallKey))
            {
                if(key == null)
                    return;
                key.SetValue("DisplayName", AppName + " " + Version);
                key.SetValue("DisplayVersion", "0.1.0");
                key.SetValue("Publisher", "yanas net contributors");
                key.SetValue("InstallLocation", dir);
                key.SetValue("UninstallString",
                    "powershell -NoProfile -ExecutionPolicy Bypass -File \"" +
                    Path.Combine(dir, "uninstall.ps1") + "\"");
                key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            }
        }

        internal static void SilentInstall(string dir, bool addPath)
        {
            Directory.CreateDirectory(dir);
            ExtractPayload(dir);
            File.WriteAllText(Path.Combine(dir, "uninstall.ps1"), UninstallScript());
            RegisterUninstall(dir);
            if(addPath)
                AddToUserPath(dir);
        }

        private static string UninstallScript()
        {
            return
                "$dir = Split-Path -Parent $MyInvocation.MyCommand.Path\r\n" +
                "$current = [Environment]::GetEnvironmentVariable('Path','User')\r\n" +
                "if ($current) {\r\n" +
                "  $parts = $current -split ';' | Where-Object { $_ -and ($_.TrimEnd('\\') -ne $dir.TrimEnd('\\')) }\r\n" +
                "  [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User')\r\n" +
                "}\r\n" +
                "Remove-Item 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\yanasnet' -Recurse -Force -ErrorAction SilentlyContinue\r\n" +
                "Set-Location $env:TEMP\r\n" +
                "Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue\r\n";
        }
    }
}
