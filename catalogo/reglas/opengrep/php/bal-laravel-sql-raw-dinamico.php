<?php
// ruleid: bal-laravel-sql-raw-dinamico
$filas = DB::select("select * from facturas where cliente = " . $request->cliente);
// ruleid: bal-laravel-sql-raw-dinamico
$q = Factura::query()->whereRaw("estado = '" . $estado . "'")->get();
// ok: bal-laravel-sql-raw-dinamico
$q2 = Factura::query()->whereRaw('total > ?', [$minimo])->get();
// ok: bal-laravel-sql-raw-dinamico
$filas2 = DB::select('select * from facturas where cliente = ?', [$request->cliente]);
// ruleid: bal-laravel-sql-raw-dinamico
$n = DB::statement("delete from notas where id = $id");
// ok: bal-laravel-sql-raw-dinamico
$texto = $coleccion->implode(", " . $sep);
