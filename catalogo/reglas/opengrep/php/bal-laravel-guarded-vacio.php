<?php
class Factura extends Model
{
    // ruleid: bal-laravel-guarded-vacio
    protected $guarded = [];
}
class Nota extends Model
{
    // ok: bal-laravel-guarded-vacio
    protected $guarded = ['id', 'user_id'];
}
