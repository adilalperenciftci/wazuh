/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../headers/shared.h"
#include "../../headers/read-alert.h"

static alert_data* parse_alert_with_flag(const char *input, int flag) {
    FILE *fp = tmpfile();
    assert_non_null(fp);

    size_t len = strlen(input);
    size_t written = fwrite(input, sizeof(char), len, fp);
    assert_int_equal(written, len);

    rewind(fp);

    alert_data *al_data = GetAlertData(flag, fp);
    fclose(fp);

    return al_data;
}

static alert_data* parse_alert_from_string(const char *input) {
    return parse_alert_with_flag(input, 0);
}

static void test_GetAlertData_buffer_underflow_fix_empty_filename(void **state) {
    (void) state;

    const char input[] =
        "** Alert 1676620577.100: - ossec,syscheck,\n"
        "2023 Feb 17 08:00:00 (agent) 192.168.0.1->syscheck\n"
        "Rule: 550 (level 7) -> 'Integrity checksum changed.'\n"
        "Integrity checksum changed for: ''\n"
        "\n";

    alert_data *al_data = parse_alert_from_string(input);

    assert_non_null(al_data);
    assert_non_null(al_data->filename);
    assert_string_equal(al_data->filename, "");

    FreeAlertData(al_data);
}

static void test_GetAlertData_valid_filename(void **state) {
    (void) state;

    const char input[] =
        "** Alert 1676620577.100: - ossec,syscheck,\n"
        "2023 Feb 17 08:00:00 (agent) 192.168.0.1->syscheck\n"
        "Rule: 550 (level 7) -> 'Integrity checksum changed.'\n"
        "Integrity checksum changed for: '/etc/passwd'\n"
        "\n";

    alert_data *al_data = parse_alert_from_string(input);

    assert_non_null(al_data);
    assert_non_null(al_data->filename);
    assert_string_equal(al_data->filename, "/etc/passwd");

    FreeAlertData(al_data);
}

static void test_GetAlertData_filename_with_spaces(void **state) {
    (void) state;

    const char input[] =
        "** Alert 1676620577.100: - ossec,syscheck,\n"
        "2023 Feb 17 08:00:00 (agent) 192.168.0.1->syscheck\n"
        "Rule: 550 (level 7) -> 'Integrity checksum changed.'\n"
        "Integrity checksum changed for: '/path/with spaces/file.txt'\n"
        "\n";

    alert_data *al_data = parse_alert_from_string(input);

    assert_non_null(al_data);
    assert_non_null(al_data->filename);
    assert_string_equal(al_data->filename, "/path/with spaces/file.txt");

    FreeAlertData(al_data);
}

static void test_GetAlertData_filename_windows_crlf(void **state) {
    (void) state;

    const char input[] =
        "** Alert 1676620577.100: - ossec,syscheck,\n"
        "2023 Feb 17 08:00:00 (agent) 192.168.0.1->syscheck\n"
        "Rule: 550 (level 7) -> 'Integrity checksum changed.'\n"
        "Integrity checksum changed for: '/var/log/auth.log'\r\n"
        "\n";

    alert_data *al_data = parse_alert_from_string(input);

    assert_non_null(al_data);
    assert_non_null(al_data->filename);

    assert_string_equal(al_data->filename, "/var/log/auth.log");

    FreeAlertData(al_data);
}

static void test_GetAlertData_header_without_log_is_skipped(void **state) {
    (void) state;

    const char input[] =
        "** Alert 1793500000.1: mail  - x\n"
        "Nov  6 11:40:01 host\n"
        "Rule: 1 (level 1) -> 'x'\n"
        "Src IP: 1.2.3.4\n"
        "** Alert 1793500000.2: mail  - y\n"
        "Nov  6 11:40:02 host\n"
        "trigger log line\n"
        "\n";

    alert_data *al_data = parse_alert_from_string(input);

    assert_non_null(al_data);
    assert_string_equal(al_data->alertid, "1793500000.2");
    assert_string_equal(al_data->group, "y");
    assert_int_equal(al_data->rule, 0);
    assert_null(al_data->comment);
    assert_null(al_data->srcip);
    assert_non_null(al_data->log);
    assert_string_equal(al_data->log[0], "trigger log line");

    FreeAlertData(al_data);
}

static void test_GetAlertData_record_with_log_ends_at_next_header(void **state) {
    (void) state;

    const char input[] =
        "** Alert 1793500000.1: mail  - syslog,sshd,\n"
        "2026 Nov 06 11:40:01 (agent) any->/var/log/auth.log\n"
        "Rule: 5760 (level 5) -> 'sshd: authentication failed.'\n"
        "first log line\n"
        "\n"
        "** Alert 1793500000.2: mail  - y\n"
        "Nov  6 11:40:02 host\n"
        "second log line\n"
        "\n";

    alert_data *al_data = parse_alert_from_string(input);

    assert_non_null(al_data);
    assert_string_equal(al_data->alertid, "1793500000.1");
    assert_int_equal(al_data->rule, 5760);
    assert_non_null(al_data->log);
    assert_string_equal(al_data->log[0], "first log line");

    FreeAlertData(al_data);
}

static void test_GetAlertData_header_without_log_resets_syscheck(void **state) {
    (void) state;

    const char input[] =
        "** Alert 1793500000.1: mail  - ossec,syscheck,\n"
        "Nov  6 11:40:01 host\n"
        "** Alert 1793500000.2: mail  - y\n"
        "Nov  6 11:40:02 host\n"
        "Integrity checksum changed for: '/etc/passwd'\n"
        "\n";

    alert_data *al_data = parse_alert_from_string(input);

    assert_non_null(al_data);
    assert_string_equal(al_data->alertid, "1793500000.2");
    assert_null(al_data->filename);

    FreeAlertData(al_data);
}

static void test_GetAlertData_header_without_log_mail_flag(void **state) {
    (void) state;

    const char input[] =
        "** Alert 1793500000.1: mail  - x\n"
        "Nov  6 11:40:01 host\n"
        "** Alert 1793500000.2: - syslog,\n"
        "Nov  6 11:40:02 host\n"
        "not mailed log line\n"
        "\n"
        "** Alert 1793500000.3: mail  - y\n"
        "Nov  6 11:40:03 host\n"
        "mailed log line\n"
        "\n";

    alert_data *al_data = parse_alert_with_flag(input, CRALERT_MAIL_SET);

    assert_non_null(al_data);
    assert_string_equal(al_data->alertid, "1793500000.3");
    assert_non_null(al_data->log);
    assert_string_equal(al_data->log[0], "mailed log line");

    FreeAlertData(al_data);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_GetAlertData_buffer_underflow_fix_empty_filename),
        cmocka_unit_test(test_GetAlertData_valid_filename),
        cmocka_unit_test(test_GetAlertData_filename_with_spaces),
        cmocka_unit_test(test_GetAlertData_filename_windows_crlf),
        cmocka_unit_test(test_GetAlertData_header_without_log_is_skipped),
        cmocka_unit_test(test_GetAlertData_record_with_log_ends_at_next_header),
        cmocka_unit_test(test_GetAlertData_header_without_log_resets_syscheck),
        cmocka_unit_test(test_GetAlertData_header_without_log_mail_flag),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
