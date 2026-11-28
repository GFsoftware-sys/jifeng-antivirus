package com.claire.guard;

import android.app.Activity;
import android.os.Bundle;
import android.widget.ArrayAdapter;
import android.widget.ListView;
import android.widget.TextView;

import java.util.List;

public class LogsActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_logs);

        ListView list = findViewById(R.id.log_list);
        TextView empty = findViewById(R.id.empty_text);
        list.setEmptyView(empty);

        List<String> logs = Prefs.getLogs(this);
        list.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_list_item_1, logs));
    }
}