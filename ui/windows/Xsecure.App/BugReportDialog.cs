// SPDX-License-Identifier: MIT

using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;

namespace Xsecure.App;

/// <summary>
/// Modal "Report a bug" dialog backed by <see cref="SentryReporter"/> with scrubbed log preview
/// and offline clipboard / GitHub Issues fallback.
/// </summary>
public static class BugReportDialog
{
    private const string GitHubIssuesUrl = "https://github.com/Ali-Fani/xsecure/issues/new";

    public static async Task ShowAsync(XamlRoot xamlRoot)
    {
        var summaryBox = new TextBox
        {
            Header = Strings.T("bug_summary_label"),
            PlaceholderText = Strings.T("bug_summary_placeholder"),
            MaxLength = 160,
        };
        var descBox = new TextBox
        {
            Header = Strings.T("bug_desc_label"),
            PlaceholderText = Strings.T("bug_desc_placeholder"),
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            MinHeight = 96,
            MaxHeight = 180,
        };
        var emailBox = new TextBox
        {
            Header = Strings.T("bug_email_label"),
            PlaceholderText = Strings.T("bug_email_placeholder"),
            MaxLength = 160,
        };
        var attachBox = new CheckBox
        {
            Content = Strings.T("bug_attach_logs"),
            IsChecked = true,
        };
        var previewText = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.NoWrap,
            FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Consolas"),
            FontSize = 11,
            MaxHeight = 180,
            Text = Strings.T("bug_preview_loading"),
        };
        var previewExpander = new Expander
        {
            Header = Strings.T("bug_preview_header"),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Content = previewText,
        };
        var statusBar = new InfoBar
        {
            IsOpen = false,
            IsClosable = false,
        };
        if (!SentryReporter.IsConfigured)
        {
            statusBar.Severity = InfoBarSeverity.Informational;
            statusBar.Message = Strings.T("bug_sentry_unconfigured_note");
            statusBar.IsOpen = true;
        }

        var panel = new StackPanel
        {
            Spacing = 10,
            MinWidth = 440,
        };
        panel.Children.Add(summaryBox);
        panel.Children.Add(descBox);
        panel.Children.Add(emailBox);
        panel.Children.Add(attachBox);
        panel.Children.Add(previewExpander);
        panel.Children.Add(statusBar);

        string? cachedDiag = null;
        _ = Task.Run(async () =>
        {
            cachedDiag = await SentryReporter.BuildDiagnosticsReportAsync().ConfigureAwait(false);
            previewText.DispatcherQueue.TryEnqueue(() => previewText.Text = cachedDiag);
        });

        var configured = SentryReporter.IsConfigured;
        var dialog = new ContentDialog
        {
            Title = Strings.T("bug_dialog_title"),
            Content = new ScrollViewer
            {
                Content = panel,
                MaxHeight = 520,
            },
            PrimaryButtonText = configured ? Strings.T("bug_btn_send") : Strings.T("bug_btn_github"),
            SecondaryButtonText = Strings.T("bug_btn_copy_diag"),
            CloseButtonText = Strings.T("btn_cancel"),
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = xamlRoot,
        };

        string? sentEventId = null;
        string? sendError = null;
        var copiedOnly = false;
        var openGithub = false;

        dialog.PrimaryButtonClick += async (sender, args) =>
        {
            if (string.IsNullOrWhiteSpace(descBox.Text) && string.IsNullOrWhiteSpace(summaryBox.Text))
            {
                args.Cancel = true;
                statusBar.Severity = InfoBarSeverity.Warning;
                statusBar.Message = Strings.T("bug_err_empty");
                statusBar.IsOpen = true;
                return;
            }

            var diag = attachBox.IsChecked == true
                ? (cachedDiag ?? await SentryReporter.BuildDiagnosticsReportAsync())
                : null;

            if (!configured)
            {
                CopyToClipboard(FormatMarkdownReport(summaryBox.Text, descBox.Text, diag));
                openGithub = true;
                return;
            }

            var deferral = args.GetDeferral();
            try
            {
                sender.IsPrimaryButtonEnabled = false;
                sender.IsSecondaryButtonEnabled = false;
                statusBar.Severity = InfoBarSeverity.Informational;
                statusBar.Message = Strings.T("bug_sending");
                statusBar.IsOpen = true;

                var (sent, eventId, err) = await SentryReporter.SubmitBugReportAsync(
                    summaryBox.Text,
                    descBox.Text,
                    emailBox.Text,
                    diag);

                if (sent)
                {
                    sentEventId = eventId;
                }
                else
                {
                    sendError = err ?? "unknown error";
                    args.Cancel = true;
                    statusBar.Severity = InfoBarSeverity.Error;
                    statusBar.Message = string.Format(Strings.T("bug_send_failed"), sendError);
                    statusBar.IsOpen = true;
                }
            }
            finally
            {
                sender.IsPrimaryButtonEnabled = true;
                sender.IsSecondaryButtonEnabled = true;
                deferral.Complete();
            }
        };

        dialog.SecondaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                var diag = cachedDiag ?? await SentryReporter.BuildDiagnosticsReportAsync();
                CopyToClipboard(FormatMarkdownReport(summaryBox.Text, descBox.Text, diag));
                copiedOnly = true;
            }
            finally
            {
                deferral.Complete();
            }
        };

        var result = await DialogGuard.ShowAsync(dialog);

        if (result == ContentDialogResult.Primary && sentEventId is not null)
        {
            var shortId = sentEventId.Length >= 8 ? sentEventId[..8] : sentEventId;
            var confirm = new ContentDialog
            {
                Title = Strings.T("bug_sent_title"),
                Content = string.Format(Strings.T("bug_sent_body"), shortId),
                PrimaryButtonText = Strings.T("btn_copy"),
                CloseButtonText = "OK",
                XamlRoot = xamlRoot,
            };
            if (await DialogGuard.ShowAsync(confirm) == ContentDialogResult.Primary)
            {
                CopyToClipboard(sentEventId);
            }
        }
        else if (result == ContentDialogResult.Primary && openGithub)
        {
            try
            {
                Process.Start(new ProcessStartInfo { FileName = GitHubIssuesUrl, UseShellExecute = true });
            }
            catch (Exception ex)
            {
                Log.Warn("could not open GitHub issues URL", ex);
            }
        }
        else if (result == ContentDialogResult.Secondary && copiedOnly)
        {
            var copiedDialog = new ContentDialog
            {
                Title = Strings.T("bug_copied_title"),
                Content = Strings.T("bug_copied_body"),
                CloseButtonText = "OK",
                XamlRoot = xamlRoot,
            };
            await DialogGuard.ShowAsync(copiedDialog);
        }
    }

    private static string FormatMarkdownReport(string summary, string description, string? diagnostics)
    {
        var body = new System.Text.StringBuilder();
        if (!string.IsNullOrWhiteSpace(summary))
            body.AppendLine($"### {SentryReporter.Scrub(summary.Trim())}").AppendLine();
        if (!string.IsNullOrWhiteSpace(description))
            body.AppendLine(SentryReporter.Scrub(description.Trim())).AppendLine();
        if (!string.IsNullOrWhiteSpace(diagnostics))
        {
            body.AppendLine("<details><summary>Diagnostics (scrubbed)</summary>").AppendLine();
            body.AppendLine("```text");
            body.AppendLine(diagnostics.TrimEnd());
            body.AppendLine("```");
            body.AppendLine("</details>");
        }
        return body.ToString();
    }

    private static void CopyToClipboard(string text)
    {
        try
        {
            var pkg = new DataPackage();
            pkg.SetText(text);
            Clipboard.SetContent(pkg);
        }
        catch (Exception ex)
        {
            Log.Warn("clipboard write failed", ex);
        }
    }
}
